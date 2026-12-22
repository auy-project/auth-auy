use auth_auy::{
    EvidenceRef, ManualTrustedVerification, SubjectId, Timestamp, TrustedAdministrator,
};

fn construct(
    administrator: TrustedAdministrator,
    target: SubjectId,
) -> ManualTrustedVerification {
    ManualTrustedVerification {
        administrator,
        target,
        authorization_ref: EvidenceRef::try_new("case-1").unwrap(),
        issued_at: Timestamp::ZERO,
        expires_at: Timestamp::ZERO,
    }
}

fn main() {
    let _ = construct as fn(TrustedAdministrator, SubjectId) -> ManualTrustedVerification;
}
