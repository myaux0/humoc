use humoc::{ArgonParams, Memory};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let params = ArgonParams::new(3, 4, Memory::mib(256))?;
    let key = params.hash(b"password", b"somesalt")?;
    println!("{key:x}");

    let derived = key.derive("space:main");
    println!("{derived:x}");

    Ok(())
}
