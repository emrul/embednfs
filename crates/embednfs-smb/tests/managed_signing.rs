use embednfs::{FileSystem, MemFs, RequestContext};
use embednfs_smb::{Access, SmbError, SmbServer, register_filesystem_share};
use std::sync::Arc;

/// Managed shares require the server to enforce signing even if a client makes it optional.
/// Origin: Managed Windows share deployment contract.
/// RFC: MS-SMB2 sections 2.2.4 and 3.3.5.4 (NEGOTIATE response security mode).
#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The assertion checks the specific registration error."
)]
async fn registration_requires_server_signing() -> Result<(), Box<dyn std::error::Error>> {
    let fs = Arc::new(MemFs::new());
    for required in [false, true] {
        let server = SmbServer::builder()
            .listen(([127, 0, 0, 1], 0).into())
            .require_signing(required)
            .user("editor", "fixture")
            .build()?;
        let grant = register_filesystem_share(
            &server.config_handle(),
            "home",
            "editor",
            Access::ReadWrite,
            fs.clone(),
            fs.root(),
            RequestContext::anonymous(),
        )
        .await;
        if required {
            grant?.retire().await?;
        } else {
            assert!(
                matches!(grant, Err(SmbError::Io(err)) if err.kind() == std::io::ErrorKind::InvalidInput)
            );
        }
    }
    Ok(())
}
