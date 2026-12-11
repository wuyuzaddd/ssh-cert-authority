module github.com/cloudtools/ssh-cert-authority

go 1.24.4

require (
	cloud.google.com/go v0.33.0
	github.com/aws/aws-sdk-go v1.15.76
	github.com/codegangsta/cli v1.20.0
	github.com/gorilla/handlers v1.4.0
	github.com/gorilla/mux v1.6.2
	github.com/jackc/pgx/v5 v5.7.2
	golang.org/x/crypto v0.31.0
	gopkg.in/yaml.v3 v3.0.1
	google.golang.org/genproto v0.0.0-20181109154231-b5d43981345b
	sshca.local/contract v0.0.0
)

// The frozen contract repository is the single source of truth for wire DTOs.
// When both repositories are checked out side by side (the documented dev
// layout), the CA service imports the contract models directly instead of
// hand-writing a second set of transport structs. CI must either check out the
// contract repo at the same relative path or replace this with a pinned module
// version. See docs/CONTRACT-VERSION.md in sshCA-center.
replace sshca.local/contract => ../sshCA-center/models/go

require (
	cloud.google.com/go/compute/metadata v0.0.0-20181115181204-d50f0e9b2506 // indirect
	github.com/golang/protobuf v1.2.0 // indirect
	github.com/google/go-cmp v0.6.0 // indirect
	github.com/googleapis/gax-go v2.0.2+incompatible // indirect
	github.com/gorilla/context v1.1.1 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/jmespath/go-jmespath v0.0.0-20160202185014-0b12d6b521d8 // indirect
	go.opencensus.io v0.18.0 // indirect
	golang.org/x/net v0.25.0 // indirect
	golang.org/x/oauth2 v0.0.0-20181106182150-f42d05182288 // indirect
	golang.org/x/sync v0.10.0 // indirect
	golang.org/x/sys v0.28.0 // indirect
	golang.org/x/text v0.21.0 // indirect
	google.golang.org/api v0.0.0-20181114235557-83a9d304b1e6 // indirect
	google.golang.org/appengine v1.1.0 // indirect
	google.golang.org/grpc v1.16.0 // indirect
)
