fn main() {
    let output = std::process::Command::new("pkg-config")
        .args(["--libs", "webkit2gtk-4.1"])
        .output()
        .expect("pkg-config required");
    assert!(
        output.status.success(),
        "WebKitGTK4.1 development libraries required for separate helper"
    );
    for flag in String::from_utf8(output.stdout).unwrap().split_whitespace() {
        if let Some(lib) = flag.strip_prefix("-l") {
            println!("cargo:rustc-link-lib={lib}")
        } else if let Some(path) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={path}")
        }
    }
}
