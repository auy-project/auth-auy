fn main() {
    fn authorize(_s: &auth_auy::SessionView) -> bool {
        _s.authorized()
    }
    let _ = authorize;
}
