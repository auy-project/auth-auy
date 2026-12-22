fn main() {
    let email = auth_auy::VerifiedEmail::try_new_verified("user@example.invalid")
        .unwrap_or_else(|_| panic!("email"));
    let identity = auth_auy::VerifiedIdentity::from_provider_evidence(
        auth_auy::ProviderKind::Google,
        auth_auy::SubjectId::try_new("subject-7f3a9c2d4e")
            .unwrap_or_else(|_| panic!("subject")),
        auth_auy::AssuranceLevel::Aal1,
        auth_auy::AuthenticationMethod::Federated,
        Some(email),
    )
    .unwrap_or_else(|_| panic!("identity"));
    assert_eq!(identity.provider(), auth_auy::ProviderKind::Google);
    let presentation = auth_auy::ChallengePresentation::try_new("{}")
        .unwrap_or_else(|_| panic!("presentation"));
    assert_eq!(presentation.as_str(), "{}");
}
