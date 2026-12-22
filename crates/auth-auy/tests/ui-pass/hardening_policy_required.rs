fn main() {
    let policy = auth_auy::HardeningPolicy::try_new(
        5,
        auth_auy::Duration::from_secs(60),
        2,
        4,
        100,
    )
    .unwrap_or_else(|_| panic!("policy"));
    assert_eq!(
        policy.admit(auth_auy::HardeningState::new(5, 0, 0, 0)),
        auth_auy::HardeningDecision::Locked
    );
}
