-- T20: SERVICE owner and policy-approved cross-Subject primary approver routing.
-- allow_cross_subject_approver snapshots approver_routing.allow_cross_subject at
-- create time. Older rows get false, preserving the historical same-Subject
-- primary route. approver_routing_reason records how policy resolved the
-- primary device (APPROVER_RULE[:name] / APPROVER_DESIGNATED / APPROVER_EXPLICIT
-- / SELF_APPROVAL); only the first two authorize a cross-Subject route.
ALTER TABLE certificate_requests
    ADD COLUMN IF NOT EXISTS allow_cross_subject_approver boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS approver_routing_reason text NOT NULL DEFAULT '';
