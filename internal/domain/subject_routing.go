package domain

// SubjectIsRequesterOrOwner reports whether subjectUUID is the request's
// Subject_UUID or, for a SERVICE request, its Subject_Owner_UUID.
//
// This is the single Go definition of the owner fallback shared by primary
// approver routing, approval fallback and the in-memory pending inbox. The
// owner arm requires a non-empty owner, so a missing owner can never match a
// blank or unrelated Subject. SQL cannot call this helper; the Postgres inbox
// mirrors the predicate in SQL and is kept honest by a cross-store parity test.
func (a AuditContext) SubjectIsRequesterOrOwner(subjectUUID string) bool {
	if subjectUUID == "" {
		return false
	}
	if subjectUUID == a.SubjectUUID {
		return true
	}
	return a.SubjectType == SubjectTypeService &&
		a.SubjectOwnerUUID != "" &&
		subjectUUID == a.SubjectOwnerUUID
}
