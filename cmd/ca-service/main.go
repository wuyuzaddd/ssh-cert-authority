package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/api"
	"github.com/cloudtools/ssh-cert-authority/internal/config"
	"github.com/cloudtools/ssh-cert-authority/internal/deviceca"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/domain"
	"github.com/cloudtools/ssh-cert-authority/internal/policy"
	"github.com/cloudtools/ssh-cert-authority/internal/signer"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
	"github.com/cloudtools/ssh-cert-authority/internal/trustguard"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

func main() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(400)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("ca-service failed", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	go func() { _ = http.ListenAndServe("127.0.0.1:6061", nil) }()
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" {
		return errors.New("SSHCA_DATABASE_URL is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := postgres.OpenWithMaxConns(ctx, cfg.DatabaseURL, cfg.DatabaseMaxConns)
	if err != nil {
		return err
	}
	defer store.Close()
	if err := postgres.Migrate(ctx, store.Pool()); err != nil {
		return err
	}

	svc := domain.NewService(store, domain.Config{
		DefaultTTL:       cfg.DefaultTTL,
		MaxTTL:           cfg.MaxTTL,
		BreakGlassMaxTTL: cfg.BreakGlassMaxTTL,
		ApprovalWindow:   cfg.ApprovalWindow,
		ClockSkew:        cfg.ClockSkew,
		IdempotencyTTL:   cfg.IdempotencyTTL,
	})

	deviceCA, err := loadDeviceCA(cfg, logger)
	if err != nil {
		return err
	}
	tokenSecret, err := loadTokenSecret(cfg, logger)
	if err != nil {
		return err
	}
	tokenManager, err := devicetoken.NewManager(tokenSecret, devicetoken.TTLs{
		Device: cfg.DeviceTokenTTL,
		// Admin tokens keep their existing fixed lifetime; approval tokens get
		// their own configurable, shorter lifetime.
		Admin:    15 * time.Minute,
		Approver: cfg.ApproverTokenTTL,
	})
	if err != nil {
		return err
	}
	deviceSvc := domain.NewDeviceService(store, domain.DeviceConfig{
		DeviceTokenTTL:      cfg.DeviceTokenTTL,
		DeviceCertTTL:       cfg.DeviceCertTTL,
		EnrollmentTokenTTL:  cfg.EnrollmentTokenTTL,
		ApproverTokenTTL:    tokenManager.TTLs().Approver,
		ApprovalIdleRevoke:  cfg.ApprovalIdleRevoke,
		HeartbeatIdleRevoke: cfg.HeartbeatIdleRevoke,
		IdempotencyTTL:      cfg.IdempotencyTTL,
	}, deviceCA, tokenManager)

	trustSvc := domain.NewTrustService(store, domain.TrustConfig{
		MaxTTL:    cfg.MaxTTL,
		ClockSkew: cfg.ClockSkew,
	})
	auditSvc := domain.NewAuditService(store)
	breakGlassSvc := domain.NewBreakGlassService(store, logger)

	// S7 WORM worker: exports PENDING/FAILED-retry audit rows to append-only
	// JSONL files. Disabled unless a target directory is configured.
	if cfg.AuditExportDir != "" {
		exporter := worm.NewExporter(store, worm.Config{
			Directory: cfg.AuditExportDir,
			Limit:     cfg.AuditExportLimit,
			Backoff:   cfg.AuditExportBackoff,
		})
		go func() {
			ticker := time.NewTicker(cfg.AuditExportInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					result, err := exporter.ExportPending(ctx)
					if err != nil {
						logger.Error("export audit WORM batch", "error", err)
					} else if result.Exported > 0 || result.Failed > 0 {
						logger.Info("exported audit WORM batch", "exported", result.Exported,
							"failed", result.Failed, "path", result.Path, "checksum", result.Checksum,
							"error", result.Err)
					}
					if removed, err := exporter.PurgeHot(ctx, cfg.AuditHotRetention, cfg.AuditExportLimit); err != nil {
						logger.Error("purge hot audit rows", "error", err)
					} else if removed > 0 {
						logger.Info("purged hot audit rows", "count", removed)
					}
					if cfg.AuditWORMRetention > 0 {
						if removed, err := worm.PurgeFiles(cfg.AuditExportDir,
							time.Now().UTC().Add(-cfg.AuditWORMRetention)); err != nil {
							logger.Error("purge WORM audit files", "error", err)
						} else if removed > 0 {
							logger.Info("purged WORM audit files", "count", removed)
						}
					}
				}
			}
		}()
	}

	// Expiry worker: the S1 state machine expires PENDING requests past their
	// approval deadline. It does not sign or issue certificates.
	go func() {
		ticker := time.NewTicker(cfg.ExpiryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				count, err := svc.ExpireDue(ctx, 100)
				if err != nil {
					logger.Error("expire due requests", "error", err)
					continue
				}
				if count > 0 {
					logger.Info("expired certificate requests", "count", count)
				}
			}
		}
	}()

	// Retention worker: EXPIRED requests stay readable for the configured
	// retention window, then receive a 410 tombstone. The row itself is kept so
	// polling clients can distinguish purge from an unknown request id.
	go func() {
		ticker := time.NewTicker(cfg.CleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				count, err := svc.PurgeExpired(ctx, cfg.RequestRetention, 100)
				if err != nil {
					logger.Error("purge expired requests", "error", err)
					continue
				}
				if count > 0 {
					logger.Info("purged expired certificate requests", "count", count)
				}
			}
		}
	}()

	// Device lifecycle worker: drops approval capability after 60 days without
	// an approval or 30 days without a heartbeat.
	go func() {
		ticker := time.NewTicker(cfg.DeviceSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				count, err := deviceSvc.RevokeStaleApprovalCapability(ctx, 100)
				if err != nil {
					logger.Error("revoke stale approval capability", "error", err)
					continue
				}
				if count > 0 {
					logger.Info("revoked stale approval capability", "count", count)
				}
			}
		}
	}()

	policyProvider, _, err := buildPolicyProvider(cfg, logger)
	if err != nil {
		return err
	}
	if capabilityPolicy, ok := policyProvider.(domain.ApprovalCapabilityPolicy); ok {
		deviceSvc = deviceSvc.WithApprovalPolicy(capabilityPolicy)
	} else {
		logger.Warn("policy provider does not implement approval capability gating; GUI enrolment defaults to eligible")
	}
	caSigner, err := signer.Open(ctx, signer.Config{
		Backend:          signer.Backend(cfg.SignerBackend),
		KeyID:            cfg.SignerKeyID,
		DevMode:          cfg.SignerDevMode,
		FilePath:         cfg.SignerFile,
		AgentSocket:      cfg.SignerAgentSocket,
		AgentKey:         cfg.SignerAgentKey,
		OpenBaoAddress:   cfg.OpenBaoAddress,
		OpenBaoToken:     cfg.OpenBaoToken,
		OpenBaoMount:     cfg.OpenBaoMount,
		OpenBaoKeyName:   cfg.OpenBaoKeyName,
		OpenBaoNamespace: cfg.OpenBaoNamespace,
		GCPKeyName:       cfg.GCPKeyName,
	})
	if err != nil {
		return err
	}
	issuer, err := signer.NewIssuer(caSigner, signer.IssuerConfig{
		MaxStandardTTL:   cfg.MaxTTL,
		MaxBreakGlassTTL: cfg.BreakGlassMaxTTL,
		ClockSkew:        cfg.ClockSkew,
	})
	if err != nil {
		return err
	}
	keyGuard := trustguard.New(store, caSigner, cfg.SignerKeyID)
	guardedIssuer := trustguard.NewIssuer(issuer, keyGuard)

	sourceIPResolver, err := api.NewSourceIPResolver(cfg.TrustedProxyCIDRs, cfg.VPNCIDRs)
	if err != nil {
		return fmt.Errorf("configure source IP resolver: %w", err)
	}

	// The approval assertion is contract-optional but policy-gated. The YAML
	// policy (directly or behind the OPA guard) owns the switch; a provider
	// that does not expose it keeps the secure default of requiring it.
	requireApprovalAssertion := true
	if assertionPolicy, ok := policyProvider.(interface{ RequireApprovalAssertion() bool }); ok {
		requireApprovalAssertion = assertionPolicy.RequireApprovalAssertion()
	}

	adminAuth := func(token string) (string, error) {
		claims, err := tokenManager.VerifyAdminToken(token)
		if err != nil {
			return "", err
		}
		return claims.Subject, nil
	}
	handler := api.NewHandlerWithProbes(api.Probes{
		Database: store.Ping,
		Signer: func(ctx context.Context) error {
			if err := keyGuard.Check(ctx); err != nil {
				return err
			}
			return signer.ProbeSigning(ctx, caSigner)
		},
	}, logger, api.DeviceOptions{
		Service:         deviceSvc,
		Admin:           adminAuth,
		RequirePeerCert: cfg.TLSCertFile != "",
	}, api.CertificateOptions{
		Requests:   svc,
		Devices:    deviceSvc,
		Policy:     policyProvider,
		Issuer:     guardedIssuer,
		BreakGlass: breakGlassSvc,
		ApproverAuth: func(token, mtlsFingerprint string) (api.ApproverPrincipal, error) {
			claims, err := tokenManager.VerifyApproverToken(token, mtlsFingerprint)
			if err != nil {
				return api.ApproverPrincipal{}, err
			}
			return api.ApproverPrincipal{
				Account:    claims.Subject,
				DeviceUUID: claims.DeviceUUID,
				AuthMethod: claims.AMR,
			}, nil
		},
		RequirePeerCert:          cfg.TLSCertFile != "",
		PollAfterSeconds:         cfg.PollAfterSeconds,
		ApproverFallback:         cfg.ApproverFallback,
		SourceIP:                 sourceIPResolver,
		Logger:                   logger,
		RequireApprovalAssertion: &requireApprovalAssertion,
	}, api.TrustOptions{
		Service:         trustSvc,
		Devices:         deviceSvc,
		RequirePeerCert: cfg.TLSCertFile != "",
	}, api.AuditOptions{
		Service:         auditSvc,
		Devices:         deviceSvc,
		RequirePeerCert: cfg.TLSCertFile != "",
	}, api.BreakGlassOptions{
		Service:         breakGlassSvc,
		Devices:         deviceSvc,
		Admin:           adminAuth,
		RequirePeerCert: cfg.TLSCertFile != "",
	})
	srv := api.NewServerWithHandler(cfg.ListenAddr, handler)
	if cfg.TLSCertFile != "" {
		tlsConfig, err := buildTLSConfig(cfg, deviceCA, store)
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsConfig
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("ca-service listening", "addr", cfg.ListenAddr, "tls", cfg.TLSCertFile != "")
		var err error
		if cfg.TLSCertFile != "" {
			err = srv.ListenAndServeTLS("", "")
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// buildPolicyProvider wires the YAML policy, the optional IdP/CMDB attribute
// adapter and the optional OPA guard. The attribute provider is always
// non-nil so target rules can never fail open or panic on a nil adapter; with
// no endpoint configured it is an empty static provider and cmdb/idp rules
// simply cannot match. OPA is installed only through configuration and is
// evaluated as a guard, never as the primary provider.
func buildPolicyProvider(cfg config.Config, logger *slog.Logger) (policy.Provider, policy.AttributeProvider, error) {
	if cfg.PolicyFile == "" {
		return nil, nil, errors.New("SSHCA_POLICY_FILE is required")
	}
	var attrs policy.AttributeProvider = policy.StaticAttributeProvider{}
	if cfg.PolicyAttributeURL != "" {
		headers := map[string]string{}
		if cfg.PolicyAttributeToken != "" {
			headers["Authorization"] = "Bearer " + cfg.PolicyAttributeToken
		}
		httpAttrs, err := policy.NewHTTPAttributeProvider(policy.HTTPAttributeConfig{
			URL:     cfg.PolicyAttributeURL,
			Timeout: cfg.PolicyAttributeTimeout,
			Headers: headers,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("configure IdP/CMDB attribute provider: %w", err)
		}
		attrs = httpAttrs
	} else {
		logger.Warn("no IdP/CMDB attribute provider configured; cmdb_groups/idp_groups rules will not match")
	}
	yamlProvider, err := policy.LoadYAMLFile(cfg.PolicyFile, attrs)
	if err != nil {
		return nil, nil, err
	}
	var provider policy.Provider = yamlProvider
	if cfg.PolicyOPAURL != "" {
		headers := map[string]string{}
		if cfg.PolicyOPAToken != "" {
			headers["Authorization"] = "Bearer " + cfg.PolicyOPAToken
		}
		opaProvider, err := policy.NewOPAProvider(policy.OPAConfig{
			URL:        cfg.PolicyOPAURL,
			Timeout:    cfg.PolicyOPATimeout,
			Headers:    headers,
			Attributes: attrs,
			PolicyID:   "opa",
		})
		if err != nil {
			return nil, nil, fmt.Errorf("configure OPA provider: %w", err)
		}
		provider = policy.NewGuardedProvider(yamlProvider, opaProvider)
		logger.Info("OPA policy guard enabled", "url", cfg.PolicyOPAURL)
	}
	return provider, attrs, nil
}

func loadDeviceCA(cfg config.Config, logger *slog.Logger) (*deviceca.Authority, error) {
	if cfg.DeviceCACertFile != "" {
		return deviceca.Load(cfg.DeviceCACertFile, cfg.DeviceCAKeyFile)
	}
	logger.Warn("SSHCA_DEVICE_CA_* not configured; generating an ephemeral device CA (development only)")
	return deviceca.NewEphemeral()
}

func loadTokenSecret(cfg config.Config, logger *slog.Logger) ([]byte, error) {
	if cfg.TokenHMACSecret != "" {
		if len(cfg.TokenHMACSecret) < 32 {
			logger.Warn("SSHCA_TOKEN_HMAC_SECRET is shorter than 32 bytes")
		}
		return []byte(cfg.TokenHMACSecret), nil
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	logger.Warn("SSHCA_TOKEN_HMAC_SECRET not configured; using an ephemeral secret (development only)")
	return secret, nil
}

func buildTLSConfig(cfg config.Config, deviceCA *deviceca.Authority, store *postgres.Store) (*tls.Config, error) {
	serverCert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    deviceCA.ClientCAPool(),
		// Enrolment authenticates with a one-time token, not mTLS, so client
		// certificates are optional at the TLS layer. Handlers that require
		// mTLS (device revocation) enforce a peer certificate explicitly.
		ClientAuth: tls.VerifyClientCertIfGiven,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			deviceUUID := state.PeerCertificates[0].Subject.CommonName
			if !domain.IsUUID(deviceUUID) {
				return errors.New("client certificate does not carry a device UUID")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			device, err := store.GetDevice(ctx, deviceUUID)
			if err != nil {
				return fmt.Errorf("unknown device certificate: %w", err)
			}
			if device.Revoked() {
				return errors.New("device is revoked")
			}
			return nil
		},
	}, nil
}
