use oqs::kem::Algorithm;

fn main() {
    oqs::init();
    lab031::report_none(None, Some(Algorithm::MlKem768.is_enabled()));
}
