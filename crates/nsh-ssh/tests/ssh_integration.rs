//! Integration tests for the `nsh-ssh` Native Shell module wrapper (zero mocks).
//!
//! Verifies re-exports, NSH capability sandbox enforcement (`capabilities.network.sockets`,
//! `capabilities.fs.read`, `capabilities.fs.write`, symlink escape rejection), live SSHv2
//! connections through `Ssh::connect`, and generated TypeScript declarations.

use nsh_ssh::{SshConfig, engine_info, parse_proxy_jump_spec};

#[test]
fn reexported_libsshc_engine_info_and_config_helpers() {
    let info = engine_info();
    assert_eq!(info.name, "libsshc");
    assert_eq!(info.protocol, "SSH-2.0");
    assert!(info.pure_rust);
    assert!(info.features.iter().any(|f| f == "sftp"));
    assert!(info.features.iter().any(|f| f == "socks5"));

    let cfg = SshConfig::parse("Host dev\n  HostName 127.0.0.1\n  User alice\n  Port 2222\n");
    let resolved = cfg.resolve("dev");
    assert_eq!(resolved.host_name, "127.0.0.1");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert_eq!(resolved.port, 2222);

    let hops = parse_proxy_jump_spec("jump@bastion:2222,edge").expect("parse hops");
    assert_eq!(hops.len(), 2);
}

#[cfg(feature = "nsh")]
mod nsh_capability_tests {
    use std::fs;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use nsh_core::access::{Access, Capabilities, FileGrants, SocketGrant, TrustedPaths};
    use nsh_core::element::{JsError, Quotas, System, codes, declarations};
    use nsh_ssh::{
        HostKeyPolicy, Ssh, SshAuthConfig, SshConnectOptions, authorize_file_access, authorize_network_access,
    };
    use russh::keys::ssh_key::rand_core::OsRng;
    use russh::keys::ssh_key::{Algorithm, PrivateKey};
    use russh::server::{self, Auth, Handler, Server};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    struct MiniSshServer;

    impl Server for MiniSshServer {
        type Handler = MiniSshSession;

        fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
            MiniSshSession
        }
    }

    struct MiniSshSession;

    impl Handler for MiniSshSession {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "tester" && password == "pass123" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }
    }

    fn make_restricted_system(root: &Path, sockets: Vec<&str>, read: Vec<&str>, write: Vec<&str>) -> System {
        let mut declared = Capabilities::default();
        for sock in sockets {
            declared
                .network
                .sockets
                .push(SocketGrant::new(sock).expect("valid socket grant"));
        }
        declared.fs = FileGrants::default();
        declared.fs.read = read.into_iter().map(str::to_owned).collect();
        declared.fs.write = write.into_iter().map(str::to_owned).collect();

        let mut paths = TrustedPaths::default();
        paths.plugin_dir = Some(root.to_path_buf());
        paths.home_dir = Some(root.to_path_buf());
        paths.cache_dir = Some(root.join("cache"));

        System::new(
            Arc::new(Access {
                declared,
                granted: None,
            }),
            Some(root.join("data")),
            paths,
            Quotas::default(),
        )
    }

    #[test]
    fn enforces_network_and_fs_capabilities_including_symlink_escape() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let data_dir = root.join("data");
        fs::create_dir_all(&data_dir).expect("create data_dir");

        let allowed_cfg = data_dir.join("ssh_config");
        fs::write(&allowed_cfg, "Host app\n  HostName 10.1.2.3\n  Port 2200\n").expect("write cfg");

        let outside_dir = TempDir::new().expect("outside dir");
        let outside_secret = outside_dir.path().join("secret_key");
        fs::write(&outside_secret, "SECRET").expect("write outside");

        // Network capability checks (Access::all() has empty sockets and MUST still deny raw TCP!)
        let unrestricted_no_sockets = System::new(
            Arc::new(Access::all()),
            Some(root.join("data")),
            TrustedPaths::default(),
            Quotas::default(),
        );
        let all_net_err = authorize_network_access(&unrestricted_no_sockets, "127.0.0.1", 2222, "connect")
            .expect_err("Access::all() without network.sockets must deny raw TCP");
        assert_eq!(JsError::from(all_net_err).code(), Some(codes::ACCESS_DENIED));

        let denied_sys = make_restricted_system(root, vec![], vec![], vec![]);
        let net_err = authorize_network_access(&denied_sys, "127.0.0.1", 2222, "connect")
            .expect_err("must deny ungranted socket");
        let js_net_err = JsError::from(net_err);
        assert_eq!(js_net_err.code(), Some(codes::ACCESS_DENIED));

        let granted_net = make_restricted_system(root, vec!["127.0.0.1:2222"], vec![], vec![]);
        authorize_network_access(&granted_net, "127.0.0.1", 2222, "connect")
            .expect("exact socket grant allowed");
        assert!(authorize_network_access(&granted_net, "127.0.0.1", 2223, "connect").is_err());

        // FS read capability checks + resolve_host_config
        let cfg_str = allowed_cfg.to_string_lossy().into_owned();
        let fs_denied = make_restricted_system(root, vec![], vec![], vec![]);
        assert!(Ssh::resolve_host_config("app".to_owned(), Some(cfg_str.clone()), fs_denied).is_err());

        let fs_read_only = make_restricted_system(root, vec![], vec!["${dataDir}"], vec![]);
        let resolved = Ssh::resolve_host_config("app".to_owned(), Some(cfg_str.clone()), fs_read_only)
            .expect("resolve_host_config permitted with fs.read");
        assert_eq!(resolved.host_name, "10.1.2.3");
        assert_eq!(resolved.port, 2200);

        // FS write denied when only fs.read is granted
        let fs_ro = make_restricted_system(root, vec![], vec!["${dataDir}"], vec![]);
        let write_err = authorize_file_access(&fs_ro, &cfg_str, true, "downloadFile")
            .expect_err("write must fail with read-only grant");
        assert_eq!(JsError::from(write_err).code(), Some(codes::ACCESS_DENIED));

        // Symlink inside granted root pointing outside must be rejected
        #[cfg(unix)]
        {
            let escape_link = data_dir.join("escape_link");
            std::os::unix::fs::symlink(&outside_secret, &escape_link).expect("create symlink");
            let fs_ro2 = make_restricted_system(root, vec![], vec!["${dataDir}"], vec![]);
            let link_str = escape_link.to_string_lossy().into_owned();
            let sym_err = authorize_file_access(&fs_ro2, &link_str, false, "connect")
                .expect_err("symlink escape outside granted root must be blocked");
            assert_eq!(JsError::from(sym_err).code(), Some(codes::ACCESS_DENIED));
        }
    }

    #[tokio::test]
    async fn nsh_ssh_connect_enforces_socket_and_known_hosts_grants_live() {
        let host_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("gen host key");
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(20),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..server::Config::default()
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind server");
        let port = listener.local_addr().expect("addr").port();
        let _server_task = tokio::spawn(async move {
            let mut srv = MiniSshServer;
            let _ = srv.run_on_socket(cfg, &listener).await;
        });

        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("data")).expect("mkdir data");
        let kh_path = root.join("data").join("known_hosts");

        let opts = SshConnectOptions {
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            username: "tester".to_owned(),
            auth: SshAuthConfig::password("pass123"),
            host_key_policy: Some(HostKeyPolicy::AcceptNew),
            known_hosts_path: Some(kh_path.to_string_lossy().into_owned()),
            connect_timeout_ms: Some(5_000),
            keepalive_interval_secs: None,
            keepalive_max: None,
            jump_hosts: None,
        };

        // Denied without socket grant
        let no_net = make_restricted_system(root, vec![], vec![], vec!["${dataDir}"]);
        let err = Ssh::connect(opts.clone(), no_net)
            .await
            .err()
            .expect("must reject without network grant");
        assert_eq!(err.code(), Some(codes::ACCESS_DENIED));

        // Denied for AcceptNew without fs.write on known_hosts
        let socket_grant = format!("127.0.0.1:{port}");
        let no_fs_write = make_restricted_system(root, vec![&socket_grant], vec!["${dataDir}"], vec![]);
        let err2 = Ssh::connect(opts.clone(), no_fs_write)
            .await
            .err()
            .expect("AcceptNew must require fs.write for known_hosts");
        assert_eq!(err2.code(), Some(codes::ACCESS_DENIED));

        // Denied for AcceptNew without fs.read on known_hosts (even when fs.write is granted)
        let no_fs_read = make_restricted_system(root, vec![&socket_grant], vec![], vec!["${dataDir}"]);
        let err3 = Ssh::connect(opts.clone(), no_fs_read)
            .await
            .err()
            .expect("AcceptNew must require fs.read as well as fs.write for known_hosts");
        assert_eq!(err3.code(), Some(codes::ACCESS_DENIED));

        // Succeeds with both socket grant and fs.read + fs.write on known_hosts
        let allowed =
            make_restricted_system(root, vec![&socket_grant], vec!["${dataDir}"], vec!["${dataDir}"]);
        let session = Ssh::connect(opts, allowed)
            .await
            .expect("authorized live SSH connect succeeds");
        assert!(session.is_connected());
        assert_eq!(session.info().port, port);
        assert!(kh_path.exists());
    }

    #[test]
    fn typescript_declarations_export_ssh_session_shell_and_port_forward() {
        let ui_set = nsh_ssh::registry();
        let dts = declarations(&ui_set, &[]);
        for symbol in [
            "Ssh",
            "SshSession",
            "SshShell",
            "PortForwardHandle",
            "connect",
            "resolveHostConfig",
            "parseHostConfig",
            "parseKnownHosts",
            "parseProxyJump",
            "exec",
            "openShell",
            "sftpStat",
            "sftpListDir",
            "sftpMkdir",
            "sftpRemove",
            "sftpRename",
            "sftpReadFile",
            "sftpWriteFile",
            "uploadFile",
            "downloadFile",
            "forwardLocal",
            "forwardRemote",
            "forwardSocks5",
            "HostKeyPolicy",
            "ForwardKind",
        ] {
            assert!(dts.contains(symbol), "declarations must export {symbol}:\n{dts}");
        }
    }
}
