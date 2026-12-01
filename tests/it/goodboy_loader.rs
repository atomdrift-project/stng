#[test]
fn shows_loader_pdb_path_and_user32() -> Result<(), Box<dyn std::error::Error>> {
    let Some(sample) = crate::common::sample_path("pe/goodboy-stage-01.exe") else {
        return Ok(());
    };
    let output = crate::stng().arg(sample).output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("basic_loader.pdb"));
    assert!(stdout.contains("user32"));

    Ok(())
}
