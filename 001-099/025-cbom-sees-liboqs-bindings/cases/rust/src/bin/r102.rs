use oqs::sig::Algorithm;

fn main() {
    oqs::init();
    lab031::report_none(None, Some(Algorithm::MlDsa65.is_enabled()));
}
