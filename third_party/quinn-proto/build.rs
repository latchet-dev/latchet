// Tells the crates that depend on this one that it is the patched copy.
//
// Cargo hands the metadata of a build script to the build scripts of the
// crates that depend on the crate directly, under DEP_<links>_<key>. The
// patched copy is the only one that carries it, so a dependent that reads the
// variable knows which quinn-proto it is really linked against, wherever that
// copy came from.
fn main() {
    println!("cargo:key_exchange_group=1");
}
