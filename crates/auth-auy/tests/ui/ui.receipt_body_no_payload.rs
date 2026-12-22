fn main() {
    fn payload(_body: &auth_auy::ReceiptBody) {}
    let _ = auth_auy::ReceiptBody::from_payload(b"raw");
    let _ = payload;
}
