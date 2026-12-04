mod icmp;
mod method;
mod net;
mod trace;

use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Parser, ValueEnum};

use method::{Icmp, Tcp, Udp};
use trace::Probe;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum MethodArg {
    Icmp,
    Udp,
    Tcp,
}

impl MethodArg {
    fn build(self, target: IpAddr, packet_len: usize) -> anyhow::Result<Box<dyn method::Method>> {
        match self {
            Self::Icmp => Ok(Box::new(Icmp::try_new(target, packet_len)?)),
            Self::Udp => Ok(Box::new(Udp::try_new(target, packet_len)?)),
            Self::Tcp => Ok(Box::new(Tcp::try_new(target)?)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum IpVersionArg {
    /// Use the IP version of --target if it is an IP address, or the resolver's first answer for a hostname.
    Auto,
    /// Use IPv4. --target must either be an IPv4 address or a hostname that resolves to at least one IPv4 address.
    V4,
    /// Use IPv6. --target must either be an IPv6 address or a hostname that resolves to at least one IPv6 address.
    V6,
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub(crate) struct Args {
    /// Target IP address or hostname to traceroute to. When a hostname, the first answer returned is used.
    #[arg(long)]
    target: String,

    /// Hop to start the trace at.
    #[arg(short, long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..))]
    first_hop: u8,

    /// Max number of hops [max: 255].
    #[arg(short = 'H', long, default_value_t = 30, value_parser = clap::value_parser!(u8).range(1..))]
    max_hops: u8,

    /// Max number of seconds to wait for each probe's response.
    #[arg(short, long = "timeout-secs", value_name = "TIMEOUT_SECS", default_value = "5", value_parser = |s: &str| s.parse().map(Duration::from_secs))]
    timeout: Duration,

    /// Packet size to use for probes, including IP headers. Ignored for TCP.
    #[arg(short, long, default_value_t = 60)]
    size: usize,

    /// Method to use for probes.
    #[arg(short, long, value_enum, default_value_t = MethodArg::Icmp)]
    method: MethodArg,

    /// IP version to use.
    #[arg(short, long, value_enum, default_value_t = IpVersionArg::Auto)]
    ip_version: IpVersionArg,

    /// Number of probes to send per hop.
    #[arg(short, long, default_value_t = 3, value_parser = clap::value_parser!(u16).range(1..))]
    count: u16,

    /// Number of probes to be tried simultaneously.
    #[arg(short = 'N', long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..))]
    simultaneous: u16,
}

/// Print the results of a trace to standard output.
fn print_results(probes: &[Probe]) {
    for hop in probes.chunk_by(|a, b| a.ttl == b.ttl) {
        print!("{:>2}", hop[0].ttl);
        print_hop_probes(hop);
        println!();

        if hop
            .iter()
            .filter_map(|probe| probe.result.as_ref())
            .any(|result| result.kind.terminates_trace())
        {
            break;
        }
    }
}

/// Print a hop's probes to standard output.
fn print_hop_probes(hop: &[Probe]) {
    let mut last_source = None;
    for probe in hop {
        match &probe.result {
            Some(result) => {
                if last_source != Some(result.source) {
                    let source = result
                        .source
                        .map_or(String::from("?"), |source| source.to_string());
                    print!("  {source}");
                    last_source = Some(result.source);
                }
                print!("  {result}");
            }
            None => print!("  *"),
        }
    }
}

/// Returns true if `want` matches `addr`'s IP version. Always returns true if `want` is
/// [`IpVersionArg::Auto`].
const fn ip_version_matches(addr: &IpAddr, want: IpVersionArg) -> bool {
    match want {
        IpVersionArg::Auto => true,
        IpVersionArg::V4 => addr.is_ipv4(),
        IpVersionArg::V6 => addr.is_ipv6(),
    }
}

/// Returns [`Some`] if `addr` is an IP address, or [`None`] otherwise.
fn maybe_ip(addr: &str) -> Option<IpAddr> {
    if let Ok(addr) = addr.parse::<SocketAddr>() {
        return Some(addr.ip());
    }

    if let Ok(addr) = addr.parse::<IpAddr>() {
        return Some(addr);
    }

    None
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    env_logger::init();

    if args.first_hop >= args.max_hops {
        bail!("--first-hop must be less than --max-hops")
    }

    let hops = args.first_hop..=args.max_hops;

    let max_probes = usize::from(u16::MAX);
    if hops.len() * usize::from(args.count) > max_probes {
        bail!("number of hops * --count must be no greater than {max_probes}");
    }

    let target = if let Some(addr) = maybe_ip(&args.target) {
        if !ip_version_matches(&addr, args.ip_version) {
            bail!("--target IP version does not match --ip-version ")
        }

        addr
    } else {
        // Even if an AAAA query was also issued on an IPv4-only system,
        // RFC 6724 destination address selection should yield an IPv4 address
        // as the first answer so [`IpVersionArg::Auto`] shouldn't yield an
        // unreachable address family.
        format!("{}:0", args.target)
            .to_socket_addrs()?
            .find(|addr| ip_version_matches(&addr.ip(), args.ip_version))
            .context("DNS lookup returned no answers matching the requested --ip-version")?
            .ip()
    };

    let method = args.method.build(target, args.size)?;

    println!(
        "tracing {} ({target}), {} hops max, {} byte packets",
        args.target, args.max_hops, args.size
    );

    let probes = trace::run(
        method.as_ref(),
        hops,
        args.timeout,
        args.count,
        args.simultaneous,
    )?;
    print_results(&probes);

    Ok(())
}
