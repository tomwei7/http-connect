use crate::client::config::{InboundConfig, InboundMode, IptablesConfig};
use crate::error::{Error, Result};
use ipnet::IpNet;
use std::net::SocketAddr;
use std::process::Command;

/// A single shell command (program + arguments) planned for iptables / ip-route management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl NetCommand {
    pub fn new<I, S>(program: impl Into<String>, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    pub fn display_line(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

/// Complete, deterministic plan of setup and cleanup commands for `iptables`/`ip6tables` + `ip`.
#[derive(Debug, Clone, Default)]
pub struct IptablesPlan {
    pub setup: Vec<NetCommand>,
    pub cleanup: Vec<NetCommand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn ipt_bin(self) -> &'static str {
        match self {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        }
    }

    fn ip_flag(self) -> &'static str {
        match self {
            Family::V4 => "-4",
            Family::V6 => "-6",
        }
    }

    fn loopback_cidr(self) -> &'static str {
        match self {
            Family::V4 => "127.0.0.0/8",
            Family::V6 => "::1/128",
        }
    }

    fn default_route(self) -> &'static str {
        match self {
            Family::V4 => "0.0.0.0/0",
            Family::V6 => "::/0",
        }
    }

    fn matches_net(self, net: &IpNet) -> bool {
        matches!(
            (self, net),
            (Family::V4, IpNet::V4(_)) | (Family::V6, IpNet::V6(_))
        )
    }
}

/// Builds a deterministic, idempotent setup & cleanup plan that intercepts ONLY
/// inbound PREROUTING TCP traffic whose destination is NOT local to the current host
/// (`-m addrtype --dst-type LOCAL -j RETURN`).
pub fn build_plan(cfg: &IptablesConfig, inbounds: &[InboundConfig]) -> Result<IptablesPlan> {
    let mut plan = IptablesPlan::default();

    let mut v4_redirect: Option<SocketAddr> = None;
    let mut v6_redirect: Option<SocketAddr> = None;
    let mut v4_tproxy: Option<SocketAddr> = None;
    let mut v6_tproxy: Option<SocketAddr> = None;

    for inbound in inbounds {
        if inbound.mode.is_transparent() && inbound.listen.port() == 0 {
            return Err(Error::Iptables(format!(
                "inbound '{}' cannot use ephemeral port 0 when automatic iptables is enabled",
                inbound.name
            )));
        }
        if inbound.mode == InboundMode::Redirect && inbound.listen.ip().is_loopback() {
            return Err(Error::Iptables(format!(
                "inbound '{}' uses REDIRECT on loopback address '{}'; Linux PREROUTING REDIRECT rewrites destination IP to the ingress interface IP, so bind '0.0.0.0:{}' or '[::]:{}' instead",
                inbound.name,
                inbound.listen,
                inbound.listen.port(),
                inbound.listen.port()
            )));
        }

        match (inbound.mode, inbound.listen) {
            (InboundMode::Http | InboundMode::Socks5, _) => continue,
            (InboundMode::Redirect, addr @ SocketAddr::V4(_)) => {
                if v4_redirect.is_none() {
                    v4_redirect = Some(addr);
                }
            }
            (InboundMode::Redirect, addr @ SocketAddr::V6(_)) => {
                if v6_redirect.is_none() {
                    v6_redirect = Some(addr);
                }
                if !inbound.ipv6_only && v4_redirect.is_none() {
                    v4_redirect = Some(addr);
                }
            }
            (InboundMode::Tproxy, addr @ SocketAddr::V4(_)) => {
                if v4_tproxy.is_none() {
                    v4_tproxy = Some(addr);
                }
            }
            (InboundMode::Tproxy, addr @ SocketAddr::V6(_)) => {
                if v6_tproxy.is_none() {
                    v6_tproxy = Some(addr);
                }
                if !inbound.ipv6_only && v4_tproxy.is_none() {
                    v4_tproxy = Some(addr);
                }
            }
        }
    }

    // If both REDIRECT and TPROXY exist for the same family, prefer TPROXY for auto-iptables
    // to avoid double-intercepting the same family.
    if let Some(addr) = v4_tproxy {
        plan_tproxy(&mut plan, cfg, Family::V4, addr);
    } else if let Some(addr) = v4_redirect {
        plan_redirect(&mut plan, cfg, Family::V4, addr);
    }

    if let Some(addr) = v6_tproxy {
        plan_tproxy(&mut plan, cfg, Family::V6, addr);
    } else if let Some(addr) = v6_redirect {
        plan_redirect(&mut plan, cfg, Family::V6, addr);
    }

    if plan.setup.is_empty() {
        return Err(Error::Iptables(
            "no eligible inbound listeners found for automatic iptables setup".into(),
        ));
    }

    Ok(plan)
}

fn plan_redirect(
    plan: &mut IptablesPlan,
    cfg: &IptablesConfig,
    family: Family,
    listen: SocketAddr,
) {
    let bin = family.ipt_bin();
    let chain = format!("{}_REDIRECT", cfg.chain_prefix);
    let comment = format!("{}:redirect", cfg.chain_prefix.to_lowercase());

    // Setup: create chain, flush, add bypass rules, add REDIRECT rule, hook PREROUTING.
    plan.setup
        .push(NetCommand::new(bin, ["-t", "nat", "-N", &chain]));
    plan.setup
        .push(NetCommand::new(bin, ["-t", "nat", "-F", &chain]));

    add_common_bypass_rules(&mut plan.setup, bin, "nat", &chain, family, cfg);

    plan.setup.push(NetCommand::new(
        bin,
        [
            "-t",
            "nat",
            "-A",
            &chain,
            "-p",
            "tcp",
            "-j",
            "REDIRECT",
            "--to-ports",
            &listen.port().to_string(),
        ],
    ));

    if cfg.in_interfaces.is_empty() {
        plan.setup.push(NetCommand::new(
            bin,
            [
                "-t",
                "nat",
                "-A",
                "PREROUTING",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                &chain,
            ],
        ));
        plan.cleanup.push(NetCommand::new(
            bin,
            [
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                &chain,
            ],
        ));
    } else {
        for iface in &cfg.in_interfaces {
            plan.setup.push(NetCommand::new(
                bin,
                [
                    "-t",
                    "nat",
                    "-A",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "-m",
                    "comment",
                    "--comment",
                    &comment,
                    "-j",
                    &chain,
                ],
            ));
            plan.cleanup.push(NetCommand::new(
                bin,
                [
                    "-t",
                    "nat",
                    "-D",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "-m",
                    "comment",
                    "--comment",
                    &comment,
                    "-j",
                    &chain,
                ],
            ));
        }
    }

    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "nat", "-F", &chain]));
    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "nat", "-X", &chain]));
}

fn plan_tproxy(plan: &mut IptablesPlan, cfg: &IptablesConfig, family: Family, listen: SocketAddr) {
    let bin = family.ipt_bin();
    let chain = format!("{}_TPROXY", cfg.chain_prefix);
    let divert_chain = format!("{}_DIVERT", cfg.chain_prefix);
    let comment = format!("{}:tproxy", cfg.chain_prefix.to_lowercase());
    let mark_hex = format!("0x{:x}", cfg.tproxy_mark);
    let mark_mask = format!("0x{:x}/0x{:x}", cfg.tproxy_mark, cfg.tproxy_mark);
    let table_str = cfg.tproxy_route_table.to_string();

    // 1. Policy routing: route marked packets to loopback for TPROXY socket delivery.
    plan.setup.push(NetCommand::new(
        "ip",
        [
            family.ip_flag(),
            "rule",
            "add",
            "fwmark",
            &mark_mask,
            "lookup",
            &table_str,
        ],
    ));
    plan.setup.push(NetCommand::new(
        "ip",
        [
            family.ip_flag(),
            "route",
            "replace",
            "local",
            family.default_route(),
            "dev",
            "lo",
            "table",
            &table_str,
        ],
    ));

    // 2. DIVERT chain for already-established transparent sockets.
    plan.setup
        .push(NetCommand::new(bin, ["-t", "mangle", "-N", &divert_chain]));
    plan.setup
        .push(NetCommand::new(bin, ["-t", "mangle", "-F", &divert_chain]));
    plan.setup.push(NetCommand::new(
        bin,
        [
            "-t",
            "mangle",
            "-A",
            &divert_chain,
            "-j",
            "MARK",
            "--set-mark",
            &mark_hex,
        ],
    ));
    plan.setup.push(NetCommand::new(
        bin,
        ["-t", "mangle", "-A", &divert_chain, "-j", "ACCEPT"],
    ));

    // 3. Main TPROXY chain.
    plan.setup
        .push(NetCommand::new(bin, ["-t", "mangle", "-N", &chain]));
    plan.setup
        .push(NetCommand::new(bin, ["-t", "mangle", "-F", &chain]));

    add_common_bypass_rules(&mut plan.setup, bin, "mangle", &chain, family, cfg);

    // Existing transparent sockets bypass TPROXY target and jump to DIVERT.
    plan.setup.push(NetCommand::new(
        bin,
        [
            "-t",
            "mangle",
            "-A",
            &chain,
            "-p",
            "tcp",
            "-m",
            "socket",
            "--transparent",
            "-j",
            &divert_chain,
        ],
    ));

    // TPROXY rule.
    let mut tproxy_args = vec![
        "-t".to_string(),
        "mangle".into(),
        "-A".into(),
        chain.clone(),
        "-p".into(),
        "tcp".into(),
        "-j".into(),
        "TPROXY".into(),
        "--on-port".into(),
        listen.port().to_string(),
        "--tproxy-mark".into(),
        mark_mask.clone(),
    ];
    if !listen.ip().is_unspecified()
        && matches!(
            (family, listen),
            (Family::V4, SocketAddr::V4(_)) | (Family::V6, SocketAddr::V6(_))
        )
    {
        tproxy_args.push("--on-ip".into());
        tproxy_args.push(listen.ip().to_string());
    }
    plan.setup.push(NetCommand::new(bin, tproxy_args));

    // 4. Hook PREROUTING.
    if cfg.in_interfaces.is_empty() {
        plan.setup.push(NetCommand::new(
            bin,
            [
                "-t",
                "mangle",
                "-A",
                "PREROUTING",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                &chain,
            ],
        ));
        plan.cleanup.push(NetCommand::new(
            bin,
            [
                "-t",
                "mangle",
                "-D",
                "PREROUTING",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                &comment,
                "-j",
                &chain,
            ],
        ));
    } else {
        for iface in &cfg.in_interfaces {
            plan.setup.push(NetCommand::new(
                bin,
                [
                    "-t",
                    "mangle",
                    "-A",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "-m",
                    "comment",
                    "--comment",
                    &comment,
                    "-j",
                    &chain,
                ],
            ));
            plan.cleanup.push(NetCommand::new(
                bin,
                [
                    "-t",
                    "mangle",
                    "-D",
                    "PREROUTING",
                    "-i",
                    iface,
                    "-p",
                    "tcp",
                    "-m",
                    "comment",
                    "--comment",
                    &comment,
                    "-j",
                    &chain,
                ],
            ));
        }
    }

    // Cleanup chains and policy routes in reverse order.
    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "mangle", "-F", &chain]));
    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "mangle", "-X", &chain]));
    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "mangle", "-F", &divert_chain]));
    plan.cleanup
        .push(NetCommand::new(bin, ["-t", "mangle", "-X", &divert_chain]));
    plan.cleanup.push(NetCommand::new(
        "ip",
        [
            family.ip_flag(),
            "route",
            "del",
            "local",
            family.default_route(),
            "dev",
            "lo",
            "table",
            &table_str,
        ],
    ));
    plan.cleanup.push(NetCommand::new(
        "ip",
        [
            family.ip_flag(),
            "rule",
            "del",
            "fwmark",
            &mark_mask,
            "lookup",
            &table_str,
        ],
    ));
}

fn add_common_bypass_rules(
    cmds: &mut Vec<NetCommand>,
    bin: &str,
    table: &str,
    chain: &str,
    family: Family,
    cfg: &IptablesConfig,
) {
    // 1. CRITICAL: Do NOT intercept traffic destined to the current host itself!
    cmds.push(NetCommand::new(
        bin,
        [
            "-t",
            table,
            "-A",
            chain,
            "-m",
            "addrtype",
            "--dst-type",
            "LOCAL",
            "-j",
            "RETURN",
        ],
    ));
    // 2. Skip multicast & broadcast.
    cmds.push(NetCommand::new(
        bin,
        [
            "-t",
            table,
            "-A",
            chain,
            "-m",
            "addrtype",
            "--dst-type",
            "MULTICAST",
            "-j",
            "RETURN",
        ],
    ));
    if family == Family::V4 {
        cmds.push(NetCommand::new(
            bin,
            [
                "-t",
                table,
                "-A",
                chain,
                "-m",
                "addrtype",
                "--dst-type",
                "BROADCAST",
                "-j",
                "RETURN",
            ],
        ));
    }
    // 3. Skip loopback range.
    cmds.push(NetCommand::new(
        bin,
        [
            "-t",
            table,
            "-A",
            chain,
            "-d",
            family.loopback_cidr(),
            "-j",
            "RETURN",
        ],
    ));
    // 4. Skip packets marked with outbound bypass fwmark.
    if let Some(mark) = cfg.bypass_fwmark {
        let mark_str = format!("0x{mark:x}");
        cmds.push(NetCommand::new(
            bin,
            [
                "-t", table, "-A", chain, "-m", "mark", "--mark", &mark_str, "-j", "RETURN",
            ],
        ));
    }
    // 5. Skip user-configured bypass CIDRs for this address family.
    for net in &cfg.bypass_cidrs {
        if family.matches_net(net) {
            cmds.push(NetCommand::new(
                bin,
                [
                    "-t",
                    table,
                    "-A",
                    chain,
                    "-d",
                    &net.to_string(),
                    "-j",
                    "RETURN",
                ],
            ));
        }
    }
}

/// RAII guard that installs iptables rules on startup and cleans them up on drop/shutdown.
pub struct IptablesGuard {
    plan: IptablesPlan,
    dry_run: bool,
    cleanup_on_exit: bool,
    cleaned: bool,
}

impl IptablesGuard {
    pub fn install(cfg: &IptablesConfig, inbounds: &[InboundConfig]) -> Result<Option<Self>> {
        if !cfg.enabled || !inbounds.iter().any(|i| i.mode.is_transparent()) {
            return Ok(None);
        }
        let plan = build_plan(cfg, inbounds)?;

        if cfg.dry_run {
            tracing::info!(
                rules = plan.setup.len(),
                "iptables dry-run enabled; printing planned setup commands"
            );
            for cmd in &plan.setup {
                tracing::info!("[iptables dry-run setup] {}", cmd.display_line());
            }
            return Ok(Some(Self {
                plan,
                dry_run: true,
                cleanup_on_exit: cfg.cleanup_on_exit,
                cleaned: false,
            }));
        }

        // Clean up any stale rules from a previous ungraceful exit before installing.
        run_cleanup_best_effort(&plan.cleanup);

        for cmd in &plan.setup {
            tracing::debug!("executing: {}", cmd.display_line());
            if let Err(e) = exec_cmd(cmd) {
                // Roll back partially installed rules so host networking stays clean.
                tracing::error!(
                    cmd = %cmd.display_line(),
                    error = %e,
                    "iptables setup command failed; rolling back"
                );
                run_cleanup_best_effort(&plan.cleanup);
                return Err(e);
            }
        }

        tracing::info!(
            commands = plan.setup.len(),
            "installed automatic iptables transparent proxy rules"
        );

        Ok(Some(Self {
            plan,
            dry_run: false,
            cleanup_on_exit: cfg.cleanup_on_exit,
            cleaned: false,
        }))
    }

    pub fn cleanup(&mut self) {
        if self.cleaned || !self.cleanup_on_exit {
            return;
        }
        self.cleaned = true;
        if self.dry_run {
            for cmd in &self.plan.cleanup {
                tracing::info!("[iptables dry-run cleanup] {}", cmd.display_line());
            }
            return;
        }
        tracing::info!("cleaning up automatic iptables transparent proxy rules");
        run_cleanup_best_effort(&self.plan.cleanup);
    }
}

impl Drop for IptablesGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn run_cleanup_best_effort(cmds: &[NetCommand]) {
    for cmd in cmds {
        let is_delete_rule = cmd.args.iter().any(|a| a == "-D");
        if is_delete_rule {
            // Remove any duplicate stale jump rules left behind by earlier crashes.
            for _ in 0..8 {
                if exec_cmd(cmd).is_err() {
                    break;
                }
            }
        } else {
            let _ = exec_cmd(cmd);
        }
    }
}

fn exec_cmd(cmd: &NetCommand) -> Result<()> {
    let output = Command::new(&cmd.program)
        .args(&cmd.args)
        .output()
        .map_err(|e| {
            Error::Iptables(format!(
                "failed to execute '{}': {e} (is '{}' installed?)",
                cmd.display_line(),
                cmd.program
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(Error::Iptables(format!(
            "command '{}' exited with {}: {}",
            cmd.display_line(),
            output.status,
            stderr
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::config::SniffConfig;

    fn sample_inbound(mode: InboundMode, listen: &str) -> InboundConfig {
        InboundConfig {
            name: "in0".into(),
            mode,
            listen: listen.parse().unwrap(),
            reuse_port: false,
            ipv6_only: true,
            socks5: None,
            sniff: SniffConfig::default(),
        }
    }

    #[test]
    fn redirect_plan_bypasses_local_host_and_redirects_non_local() {
        let cfg = IptablesConfig {
            enabled: true,
            in_interfaces: vec!["eth1".into()],
            bypass_cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            bypass_fwmark: Some(0x1),
            ..IptablesConfig::default()
        };

        let plan = build_plan(
            &cfg,
            &[sample_inbound(InboundMode::Redirect, "0.0.0.0:12345")],
        )
        .unwrap();
        let lines: Vec<String> = plan.setup.iter().map(NetCommand::display_line).collect();

        // Must bypass LOCAL host traffic first in the custom chain.
        assert!(lines.iter().any(|l| {
            l == "iptables -t nat -A HTTP_CONNECT_REDIRECT -m addrtype --dst-type LOCAL -j RETURN"
        }));
        assert!(
            lines.iter().any(|l| {
                l == "iptables -t nat -A HTTP_CONNECT_REDIRECT -d 10.0.0.0/8 -j RETURN"
            })
        );
        assert!(lines.iter().any(|l| {
            l == "iptables -t nat -A HTTP_CONNECT_REDIRECT -p tcp -j REDIRECT --to-ports 12345"
        }));
        assert!(lines.iter().any(|l| {
            l.contains("-A PREROUTING -i eth1 -p tcp") && l.ends_with("-j HTTP_CONNECT_REDIRECT")
        }));

        // Cleanup removes jump, flushes, and deletes chain.
        let clean: Vec<String> = plan.cleanup.iter().map(NetCommand::display_line).collect();
        assert!(clean.iter().any(|l| l.contains("-D PREROUTING -i eth1")));
        assert!(
            clean
                .iter()
                .any(|l| l == "iptables -t nat -X HTTP_CONNECT_REDIRECT")
        );
    }

    #[test]
    fn tproxy_plan_sets_policy_routing_divert_and_bypasses_local() {
        let cfg = IptablesConfig {
            enabled: true,
            tproxy_mark: 0x10,
            tproxy_route_table: 100,
            ..IptablesConfig::default()
        };

        let plan = build_plan(
            &cfg,
            &[sample_inbound(InboundMode::Tproxy, "0.0.0.0:12345")],
        )
        .unwrap();
        let lines: Vec<String> = plan.setup.iter().map(NetCommand::display_line).collect();

        assert!(
            lines
                .iter()
                .any(|l| { l == "ip -4 rule add fwmark 0x10/0x10 lookup 100" })
        );
        assert!(
            lines
                .iter()
                .any(|l| { l == "ip -4 route replace local 0.0.0.0/0 dev lo table 100" })
        );
        assert!(lines.iter().any(|l| {
            l == "iptables -t mangle -A HTTP_CONNECT_TPROXY -m addrtype --dst-type LOCAL -j RETURN"
        }));
        assert!(
            lines
                .iter()
                .any(|l| { l.contains("-j TPROXY --on-port 12345 --tproxy-mark 0x10/0x10") })
        );

        let clean: Vec<String> = plan.cleanup.iter().map(NetCommand::display_line).collect();
        assert!(
            clean
                .iter()
                .any(|l| l == "ip -4 rule del fwmark 0x10/0x10 lookup 100")
        );
        assert!(
            clean
                .iter()
                .any(|l| l == "iptables -t mangle -X HTTP_CONNECT_DIVERT")
        );
    }

    #[test]
    fn explicit_proxy_listeners_do_not_change_transparent_rules() {
        let cfg = IptablesConfig {
            enabled: true,
            dry_run: true,
            ..IptablesConfig::default()
        };
        let mut listeners = vec![
            sample_inbound(InboundMode::Http, "127.0.0.1:3128"),
            sample_inbound(InboundMode::Socks5, "127.0.0.1:0"),
        ];
        assert!(IptablesGuard::install(&cfg, &listeners).unwrap().is_none());
        listeners.push(sample_inbound(InboundMode::Tproxy, "0.0.0.0:12345"));
        let only_transparent = build_plan(&cfg, &listeners[2..]).unwrap();
        let mixed = build_plan(&cfg, &listeners).unwrap();
        assert_eq!(mixed.setup, only_transparent.setup);
        assert_eq!(mixed.cleanup, only_transparent.cleanup);
    }

    #[test]
    fn reject_redirect_on_loopback_and_ephemeral_port() {
        let cfg = IptablesConfig {
            enabled: true,
            ..IptablesConfig::default()
        };
        let err = build_plan(
            &cfg,
            &[sample_inbound(InboundMode::Redirect, "127.0.0.1:12345")],
        )
        .unwrap_err();
        assert!(err.to_string().contains("loopback"));

        let err2 =
            build_plan(&cfg, &[sample_inbound(InboundMode::Tproxy, "0.0.0.0:0")]).unwrap_err();
        assert!(err2.to_string().contains("port 0"));
    }
}
