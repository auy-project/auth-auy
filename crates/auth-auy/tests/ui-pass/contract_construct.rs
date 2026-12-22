fn main() {
    let assurance = auth_auy::Assurance::new(
        auth_auy::AssuranceLevel::Aal2,
        auth_auy::AssuranceSource::Policy,
    );
    assert_eq!(assurance.level(), auth_auy::AssuranceLevel::Aal2);
    let identity = auth_auy::VerifiedEmail::try_new_verified("user@example.invalid").unwrap_or_else(|_| panic!("email"));
    assert!(!format!("{identity:?}").contains("user@example.invalid"));
    let policy = auth_auy::HardeningPolicy::recommended().unwrap_or_else(|_| panic!("policy"));
    assert_eq!(
        policy.admit(auth_auy::HardeningState::new(0, 0, 0, 0)),
        auth_auy::HardeningDecision::Allowed
    );
}
