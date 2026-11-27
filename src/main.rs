use humoc::argon::{mem_mib, new_argon_params};

fn main() {
    let params = new_argon_params(3, 4, mem_mib(256)).expect("invalid argon2 params");
    let key = params.hash(b"password", b"somesalt");
    println!("{key:x}");

    let derived = key.derive("space:main");
    println!("{derived:x}");
}
