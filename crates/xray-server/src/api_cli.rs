//! Xray-core compatible `xray api <subcommand>` cleartext HTTP/2 gRPC CLI client.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use prost::Message;
use serde_json::{json, Value};
use tokio::net::TcpStream;

use crate::api::{
    AddRuleRequest, AddRuleResponse, AddUserOperation, AlterInboundRequest, CidrProto, CipherType,
    GetAllOnlineUsersResponse, GetBalancerInfoRequest, GetBalancerInfoResponse,
    GetInboundUserRequest, GetInboundUserResponse, GetInboundUsersCountResponse,
    GetStatsOnlineIpListResponse, GetStatsRequest, GetStatsResponse, GetUsersStatsRequest,
    GetUsersStatsResponse, HysteriaAccount, IpRuleProto, ListInboundsRequest, ListInboundsResponse,
    ListOutboundsRequest, ListOutboundsResponse, ListRuleRequest, ListRuleResponse,
    OverrideBalancerTargetRequest, OverrideBalancerTargetResponse, ProbeOutboundsRequest,
    ProbeOutboundsResponse, ProtocolUser, QueryStatsRequest, QueryStatsResponse,
    RemoveInboundRequest, RemoveInboundResponse, RemoveOutboundRequest, RemoveOutboundResponse,
    RemoveRuleRequest, RemoveRuleResponse, RemoveUserOperation, RestartLoggerRequest,
    RestartLoggerResponse, RouterConfigProto, RoutingRuleProto, Shadowsocks2022Account,
    ShadowsocksAccount, SysStatsResponse, TrojanAccount, TypedMessage,
    UpdateSubjectSelectorRequest, UpdateSubjectSelectorResponse, VlessAccount, VmessAccount,
};
use crate::program_name;

macro_rules! outln {
    ($($arg:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

const MAX_GRPC_RESPONSE: usize = 8 << 20;

pub fn print_help(sub: Option<&str>) {
    let name = program_name();
    match sub {
        Some(cmd) => {
            outln!("usage: {name} api {cmd} [-s 127.0.0.1:8080] [-t 3] [options]");
        }
        None => {
            outln!("usage: {name} api <subcommand> [-s 127.0.0.1:8080] [-t 3] [options]");
            outln!();
            outln!("Subcommands:");
            outln!("  statssys              Retrieve system statistics");
            outln!("  stats                 Retrieve statistics (-name, -reset)");
            outln!("  statsquery            Query statistics (-pattern, -reset)");
            outln!("  statsonline           Retrieve online session count (-email)");
            outln!("  statsonlineiplist     Retrieve online IPs (-email | -all [-include-traffic] [-reset])");
            outln!("  statsgetallonlineusers Retrieve all online users");
            outln!("  restartlogger         Restart logger");
            outln!("  lsi                   List inbounds (-isOnlyTags)");
            outln!("  lso                   List outbounds");
            outln!("  rmi                   Remove inbounds (<json_file|tag>...)");
            outln!("  rmo                   Remove outbounds (<json_file|tag>...)");
            outln!("  inbounduser (lsiu)    Retrieve inbound users (-tag, -email)");
            outln!("  inboundusercount (lsiuc) Retrieve inbound user count (-tag)");
            outln!("  adu                   Add users to inbounds (<c1.json>...)");
            outln!("  rmu (rmiu)            Remove users from inbound (-tag <email>...)");
            outln!("  lsrules               List routing rules");
            outln!("  rmrules               Remove routing rules ([ruleTag]...)");
            outln!("  sib                   Block connections by source IP");
            outln!("  bi                    Retrieve balancer info ([balancer]...)");
            outln!(
                "  bo                    Override balancer target (-b <balancer> <target> | -r)"
            );
            outln!("  probeobs              Trigger immediate observatory probe (<tag>...)");
            outln!(
                "  obssel                Update observatory subjectSelector ([-probe] <prefix>...)"
            );
        }
    }
}

pub fn run(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        print_help(None);
        return ExitCode::SUCCESS;
    };
    if matches!(sub, "-h" | "-help" | "--help" | "help") {
        print_help(args.get(1).map(String::as_str));
        return ExitCode::SUCCESS;
    }

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(execute(sub, &args[1..])) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

struct SharedOpts {
    server: String,
    timeout_secs: u64,
    json: bool,
}

impl Default for SharedOpts {
    fn default() -> Self {
        Self {
            server: "127.0.0.1:8080".to_owned(),
            timeout_secs: 3,
            json: false,
        }
    }
}

fn parse_bool(value: Option<&str>) -> Result<bool, String> {
    match value {
        None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        Some(other) => Err(format!("invalid boolean value {other:?}")),
    }
}

struct ParsedArgs {
    shared: SharedOpts,
    strs: Vec<(String, String)>,
    bools: Vec<(String, bool)>,
    positional: Vec<String>,
}

fn parse_args(
    args: &[String],
    string_flags: &[&str],
    bool_flags: &[&str],
) -> Result<ParsedArgs, String> {
    let mut shared = SharedOpts::default();
    let mut strs = Vec::new();
    let mut bools = Vec::new();
    let mut positional = Vec::new();
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        if !arg.starts_with('-') || arg == "-" {
            positional.push(arg.clone());
            continue;
        }
        let raw = arg.trim_start_matches('-');
        let (key, eq_val) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw, None),
        };
        if key == "s" || key == "server" {
            let val = match eq_val {
                Some(v) => v,
                None => iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| format!("flag needs an argument: {arg}"))?,
            };
            shared.server = val.to_owned();
        } else if key == "t" || key == "timeout" {
            let val = match eq_val {
                Some(v) => v,
                None => iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| format!("flag needs an argument: {arg}"))?,
            };
            shared.timeout_secs = val
                .parse()
                .map_err(|_| format!("invalid timeout {val:?}"))?;
        } else if key == "json" {
            shared.json = parse_bool(eq_val)?;
        } else if string_flags.contains(&key) {
            let val = match eq_val {
                Some(v) => v,
                None => iter
                    .next()
                    .map(String::as_str)
                    .ok_or_else(|| format!("flag needs an argument: {arg}"))?,
            };
            strs.push((key.to_owned(), val.to_owned()));
        } else if bool_flags.contains(&key) {
            bools.push((key.to_owned(), parse_bool(eq_val)?));
        } else {
            return Err(format!("flag provided but not defined: {arg}"));
        }
    }
    Ok(ParsedArgs {
        shared,
        strs,
        bools,
        positional,
    })
}

fn get_str(strs: &[(String, String)], key: &str) -> String {
    strs.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn get_bool(bools: &[(String, bool)], key: &str) -> bool {
    bools
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| *v)
        .unwrap_or(false)
}

fn frame_grpc_message<M: Message>(msg: &M) -> Bytes {
    let payload = msg.encode_to_vec();
    let mut framed = BytesMut::with_capacity(5 + payload.len());
    framed.put_u8(0);
    framed.put_u32(payload.len() as u32);
    framed.put_slice(&payload);
    framed.freeze()
}

pub async fn grpc_unary<Req: Message, Resp: Message + Default>(
    server: &str,
    path: &str,
    req: &Req,
    timeout: Duration,
) -> Result<Resp, String> {
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(server)
            .await
            .map_err(|e| format!("failed to dial {server}: {e}"))?;
        let (mut send_req, conn) = h2::client::handshake(tcp)
            .await
            .map_err(|e| format!("h2 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{server}{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| format!("failed to build request: {e}"))?;

        let (resp_fut, mut send_stream) = send_req
            .send_request(request, false)
            .map_err(|e| format!("failed to send request: {e}"))?;
        send_stream
            .send_data(frame_grpc_message(req), true)
            .map_err(|e| format!("failed to send request body: {e}"))?;

        let response = resp_fut.await.map_err(|e| format!("rpc error: {e}"))?;
        let initial_headers = response.headers().clone();
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| format!("failed to read response body: {e}"))?;
            if data.len() + chunk.len() > MAX_GRPC_RESPONSE {
                return Err("gRPC response exceeds size limit".into());
            }
            data.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let trailers = body
            .trailers()
            .await
            .map_err(|e| format!("failed to read trailers: {e}"))?;

        let status = trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .or_else(|| initial_headers.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if status != 0 {
            let msg = trailers
                .as_ref()
                .and_then(|t| t.get("grpc-message"))
                .or_else(|| initial_headers.get("grpc-message"))
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown gRPC error");
            return Err(format!("rpc error: code = {status} desc = {msg}"));
        }
        if data.is_empty() {
            return Ok(Resp::default());
        }
        if data.len() < 5 {
            return Err("truncated gRPC frame".into());
        }
        let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
        if data.len() < 5 + len {
            return Err("truncated gRPC payload".into());
        }
        Resp::decode(&data[5..5 + len]).map_err(|e| format!("failed to decode response: {e}"))
    })
    .await
    .map_err(|_| format!("rpc error: deadline exceeded dialing {server}"))?
}

fn print_json(value: &Value) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        outln!("{text}");
    }
}

fn read_stdin_or_file(arg: &str) -> Result<String, String> {
    if arg == "stdin:" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(arg).map_err(|e| format!("failed to read {arg}: {e}"))
    }
}

fn extract_tags_from_json(arg: &str, array_key: &str) -> Option<Vec<String>> {
    let raw = read_stdin_or_file(arg).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let arr = val.get(array_key)?.as_array()?;
    Some(
        arr.iter()
            .filter_map(|item| item.get("tag").and_then(Value::as_str).map(str::to_owned))
            .collect(),
    )
}

async fn execute(sub: &str, args: &[String]) -> Result<(), String> {
    match sub {
        "statssys" => {
            let ParsedArgs { shared, .. } = parse_args(args, &[], &[])?;
            let resp: SysStatsResponse = grpc_unary(
                &shared.server,
                "/xray.app.stats.command.StatsService/GetSysStats",
                &crate::api::RestartLoggerRequest {},
                Duration::from_secs(shared.timeout_secs),
            )
            .await?;
            print_json(&json!({
                "NumGoroutine": resp.num_goroutine,
                "Alloc": resp.alloc,
                "Sys": resp.sys,
                "Uptime": resp.uptime,
            }));
        }
        "stats" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                ..
            } = parse_args(args, &["name"], &["reset"])?;
            let resp: GetStatsResponse = grpc_unary(
                &shared.server,
                "/xray.app.stats.command.StatsService/GetStats",
                &GetStatsRequest {
                    name: get_str(&strs, "name"),
                    reset: get_bool(&bools, "reset"),
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to get stats: {e}"))?;
            let stat = resp.stat.map(|s| json!({"name": s.name, "value": s.value}));
            print_json(&json!({"stat": stat}));
        }
        "statsquery" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                ..
            } = parse_args(args, &["pattern"], &["reset"])?;
            let resp: QueryStatsResponse = grpc_unary(
                &shared.server,
                "/xray.app.stats.command.StatsService/QueryStats",
                &QueryStatsRequest {
                    pattern: get_str(&strs, "pattern"),
                    reset: get_bool(&bools, "reset"),
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to query stats: {e}"))?;
            let stats: Vec<Value> = resp
                .stat
                .into_iter()
                .map(|s| json!({"name": s.name, "value": s.value}))
                .collect();
            print_json(&json!({"stat": stats}));
        }
        "statsonline" => {
            let ParsedArgs { shared, strs, .. } = parse_args(args, &["email"], &[])?;
            let name = format!("user>>>{}>>>online", get_str(&strs, "email"));
            let resp: GetStatsResponse = grpc_unary(
                &shared.server,
                "/xray.app.stats.command.StatsService/GetStatsOnline",
                &GetStatsRequest { name, reset: false },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to get stats: {e}"))?;
            let stat = resp.stat.map(|s| json!({"name": s.name, "value": s.value}));
            print_json(&json!({"stat": stat}));
        }
        "statsonlineiplist" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                ..
            } = parse_args(args, &["email"], &["all", "include-traffic", "reset"])?;
            let email = get_str(&strs, "email");
            let all = get_bool(&bools, "all");
            if all && !email.is_empty() {
                return Err("-all and -email are mutually exclusive".into());
            }
            if !all && email.is_empty() {
                return Err("either -all or -email must be specified".into());
            }
            if all {
                let resp: GetUsersStatsResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.stats.command.StatsService/GetUsersStats",
                    &GetUsersStatsRequest {
                        include_traffic: get_bool(&bools, "include-traffic"),
                        reset: get_bool(&bools, "reset"),
                    },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to get stats: {e}"))?;
                let users: Vec<Value> = resp
                    .users
                    .into_iter()
                    .map(|u| {
                        let ips: Vec<Value> = u
                            .ips
                            .into_iter()
                            .map(|ip| json!({"ip": ip.ip, "last_seen": ip.last_seen}))
                            .collect();
                        let traffic = u
                            .traffic
                            .map(|t| json!({"uplink": t.uplink, "downlink": t.downlink}));
                        json!({"email": u.email, "ips": ips, "traffic": traffic})
                    })
                    .collect();
                print_json(&json!({"users": users}));
            } else {
                let name = format!("user>>>{email}>>>online");
                let resp: GetStatsOnlineIpListResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
                    &GetStatsRequest { name, reset: false },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to get stats: {e}"))?;
                print_json(&json!({"name": resp.name, "ips": resp.ips}));
            }
        }
        "statsgetallonlineusers" => {
            let ParsedArgs { shared, .. } = parse_args(args, &[], &[])?;
            let resp: GetAllOnlineUsersResponse = grpc_unary(
                &shared.server,
                "/xray.app.stats.command.StatsService/GetAllOnlineUsers",
                &RestartLoggerRequest {},
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to get stats: {e}"))?;
            print_json(&json!({"users": resp.users}));
        }
        "restartlogger" => {
            let ParsedArgs { shared, .. } = parse_args(args, &[], &[])?;
            let _resp: RestartLoggerResponse = grpc_unary(
                &shared.server,
                "/xray.app.log.command.LoggerService/RestartLogger",
                &RestartLoggerRequest {},
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to restart logger: {e}"))?;
            print_json(&json!({}));
        }
        "lsi" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                ..
            } = parse_args(args, &["isOnlyTags"], &[])?;
            let is_only_tags =
                get_str(&strs, "isOnlyTags") == "true" || get_bool(&bools, "isOnlyTags");
            let resp: ListInboundsResponse = grpc_unary(
                &shared.server,
                "/xray.app.proxyman.command.HandlerService/ListInbounds",
                &ListInboundsRequest { is_only_tags },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to list inbounds: {e}"))?;
            let inbounds: Vec<Value> = resp
                .inbounds
                .into_iter()
                .map(|i| {
                    json!({
                        "tag": i.tag,
                        "receiverSettings": i.receiver_settings.map(|m| m.r#type),
                        "proxySettings": i.proxy_settings.map(|m| m.r#type),
                    })
                })
                .collect();
            print_json(&json!({"inbounds": inbounds}));
        }
        "lso" => {
            let ParsedArgs { shared, .. } = parse_args(args, &[], &[])?;
            let resp: ListOutboundsResponse = grpc_unary(
                &shared.server,
                "/xray.app.proxyman.command.HandlerService/ListOutbounds",
                &ListOutboundsRequest {},
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to list outbounds: {e}"))?;
            let outbounds: Vec<Value> = resp
                .outbounds
                .into_iter()
                .map(|o| {
                    json!({
                        "tag": o.tag,
                        "senderSettings": o.sender_settings.map(|m| m.r#type),
                        "proxySettings": o.proxy_settings.map(|m| m.r#type),
                        "expire": o.expire,
                        "comment": o.comment,
                    })
                })
                .collect();
            print_json(&json!({"outbounds": outbounds}));
        }
        "rmi" => {
            let ParsedArgs {
                shared,
                mut positional,
                ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                positional.push("stdin:".to_owned());
            }
            let mut tags = Vec::new();
            for arg in &positional {
                if let Some(found) = extract_tags_from_json(arg, "inbounds") {
                    tags.extend(found);
                } else {
                    tags.push(arg.clone());
                }
            }
            if tags.is_empty() {
                return Err("no inbound to remove".into());
            }
            for tag in tags {
                outln!("removing: {tag}");
                let _: RemoveInboundResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.proxyman.command.HandlerService/RemoveInbound",
                    &RemoveInboundRequest { tag },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to remove inbound: {e}"))?;
                print_json(&json!({}));
            }
        }
        "rmo" => {
            let ParsedArgs {
                shared,
                mut positional,
                ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                positional.push("stdin:".to_owned());
            }
            let mut tags = Vec::new();
            for arg in &positional {
                if let Some(found) = extract_tags_from_json(arg, "outbounds") {
                    tags.extend(found);
                } else {
                    tags.push(arg.clone());
                }
            }
            if tags.is_empty() {
                return Err("no outbound to remove".into());
            }
            for tag in tags {
                outln!("removing: {tag}");
                let _: RemoveOutboundResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.proxyman.command.HandlerService/RemoveOutbound",
                    &RemoveOutboundRequest { tag },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to remove outbound: {e}"))?;
                print_json(&json!({}));
            }
        }
        "inbounduser" | "lsiu" => {
            let ParsedArgs { shared, strs, .. } = parse_args(args, &["tag", "email"], &[])?;
            let resp: GetInboundUserResponse = grpc_unary(
                &shared.server,
                "/xray.app.proxyman.command.HandlerService/GetInboundUsers",
                &GetInboundUserRequest {
                    tag: get_str(&strs, "tag"),
                    email: get_str(&strs, "email"),
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to get inbound user: {e}"))?;
            let users: Vec<Value> = resp
                .users
                .into_iter()
                .map(|u| {
                    json!({
                        "level": u.level,
                        "email": u.email,
                        "account": u.account.map(|a| a.r#type),
                    })
                })
                .collect();
            print_json(&json!({"users": users}));
        }
        "inboundusercount" | "lsiuc" => {
            let ParsedArgs { shared, strs, .. } = parse_args(args, &["tag"], &[])?;
            let resp: GetInboundUsersCountResponse = grpc_unary(
                &shared.server,
                "/xray.app.proxyman.command.HandlerService/GetInboundUsersCount",
                &GetInboundUserRequest {
                    tag: get_str(&strs, "tag"),
                    email: String::new(),
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to get inbound user count: {e}"))?;
            print_json(&json!({"count": resp.count}));
        }
        "rmu" | "rmiu" => {
            let ParsedArgs {
                shared,
                strs,
                positional,
                ..
            } = parse_args(args, &["tag"], &[])?;
            let tag = get_str(&strs, "tag");
            if tag.is_empty() {
                return Err("inbound tag not specified".into());
            }
            let mut success = 0usize;
            for email in positional {
                outln!("remove user: {email}");
                let op = RemoveUserOperation { email };
                let res: Result<serde_json::Value, String> =
                    grpc_unary::<AlterInboundRequest, RestartLoggerResponse>(
                        &shared.server,
                        "/xray.app.proxyman.command.HandlerService/AlterInbound",
                        &AlterInboundRequest {
                            tag: tag.clone(),
                            operation: Some(TypedMessage {
                                r#type: "xray.app.proxyman.command.RemoveUserOperation".into(),
                                value: op.encode_to_vec().into(),
                            }),
                        },
                        Duration::from_secs(shared.timeout_secs),
                    )
                    .await
                    .map(|_| json!({}));
                match res {
                    Ok(_) => success += 1,
                    Err(e) => outln!("{e}"),
                }
            }
            outln!("Removed {success} user(s) in total.");
        }
        "lsrules" => {
            let ParsedArgs { shared, .. } = parse_args(args, &[], &[])?;
            let resp: ListRuleResponse = grpc_unary(
                &shared.server,
                "/xray.app.router.command.RoutingService/ListRule",
                &ListRuleRequest {},
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to list rules: {e}"))?;
            let rules: Vec<Value> = resp
                .rules
                .into_iter()
                .map(|r| json!({"tag": r.tag, "ruleTag": r.rule_tag}))
                .collect();
            print_json(&json!({"rules": rules}));
        }
        "rmrules" => {
            let ParsedArgs {
                shared,
                mut positional,
                ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                positional.push("stdin:".to_owned());
            }
            for rule_tag in positional {
                let _: RemoveRuleResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.router.command.RoutingService/RemoveRule",
                    &RemoveRuleRequest { rule_tag },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to perform RemoveRule: {e}"))?;
                print_json(&json!({}));
            }
        }
        "probeobs" => {
            let ParsedArgs {
                shared, positional, ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                return Err("usage: xray api probeobs [--server=...] <tag>...".into());
            }
            let resp: ProbeOutboundsResponse = grpc_unary(
                &shared.server,
                "/xray.core.app.observatory.command.ObservatoryService/ProbeOutbounds",
                &ProbeOutboundsRequest { tags: positional },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to probe outbounds: {e}"))?;
            let list: Vec<Value> = resp
                .status
                .into_iter()
                .map(|s| {
                    json!({
                        "outbound_tag": s.outbound_tag,
                        "alive": s.alive,
                        "delay": s.delay,
                        "last_error_reason": s.last_error_reason,
                        "last_try_time": s.last_try_time,
                        "last_seen_time": s.last_seen_time,
                    })
                })
                .collect();
            print_json(&json!({ "status": list }));
        }
        "obssel" => {
            let ParsedArgs {
                shared,
                bools,
                positional,
                ..
            } = parse_args(args, &[], &["probe"])?;
            let probe_now = get_bool(&bools, "probe");
            let _: UpdateSubjectSelectorResponse = grpc_unary(
                &shared.server,
                "/xray.core.app.observatory.command.ObservatoryService/UpdateSubjectSelector",
                &UpdateSubjectSelectorRequest {
                    subject_selector: positional,
                    probe_now,
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to update subjectSelector: {e}"))?;
            print_json(&json!({}));
        }
        "bi" => {
            let ParsedArgs {
                shared,
                mut positional,
                ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                positional.push(String::new());
            }
            for tag in positional {
                let resp: GetBalancerInfoResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.router.command.RoutingService/GetBalancerInfo",
                    &GetBalancerInfoRequest { tag },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to get health information: {e}"))?;
                if shared.json {
                    let b = resp.balancer.map(|b| {
                        json!({
                            "override": b.override_info.map(|o| json!({"target": o.target})),
                            "principle_target": b.principle_target.map(|p| json!({"tag": p.tag})),
                        })
                    });
                    print_json(&json!({"balancer": b}));
                } else if let Some(b) = resp.balancer {
                    if let Some(ov) = b.override_info {
                        outln!("  - Selecting Override:");
                        outln!("    1   {}", ov.target);
                    }
                    outln!("  - Selects:");
                    if let Some(pt) = b.principle_target {
                        for (i, o) in pt.tag.iter().enumerate() {
                            outln!("    {:<4}{o}", i + 1);
                        }
                    }
                }
            }
        }
        "bo" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                positional,
            } = parse_args(args, &["b", "balancer"], &["r", "remove"])?;
            let balancer = {
                let b = get_str(&strs, "balancer");
                if b.is_empty() {
                    get_str(&strs, "b")
                } else {
                    b
                }
            };
            if balancer.is_empty() {
                return Err("balancer tag not specified".into());
            }
            let remove = get_bool(&bools, "remove") || get_bool(&bools, "r");
            let target = if remove {
                String::new()
            } else {
                positional
                    .first()
                    .cloned()
                    .ok_or_else(|| "target outbound tag not specified".to_owned())?
            };
            let _: OverrideBalancerTargetResponse = grpc_unary(
                &shared.server,
                "/xray.app.router.command.RoutingService/OverrideBalancerTarget",
                &OverrideBalancerTargetRequest {
                    balancer_tag: balancer,
                    target,
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to override balancer target: {e}"))?;
        }
        "adu" => {
            let ParsedArgs {
                shared, positional, ..
            } = parse_args(args, &[], &[])?;
            if positional.is_empty() {
                return Err("no config file specified".into());
            }
            let mut total_added = 0usize;
            for path in &positional {
                let raw = read_stdin_or_file(path)?;
                let doc: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("failed to decode {path}: {e}"))?;
                let Some(inbounds) = doc.get("inbounds").and_then(Value::as_array) else {
                    continue;
                };
                for inb in inbounds {
                    let Some(tag) = inb
                        .get("tag")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty())
                    else {
                        continue;
                    };
                    let protocol = inb
                        .get("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let settings = inb.get("settings").unwrap_or(&Value::Null);
                    let default_method = settings
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let list = settings
                        .get("clients")
                        .or_else(|| settings.get("users"))
                        .and_then(Value::as_array);
                    let Some(users) = list else { continue };
                    outln!("processing inbound: {tag}");
                    for u in users {
                        let email = u
                            .get("email")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        if email.is_empty() {
                            continue;
                        }
                        let level = u.get("level").and_then(Value::as_u64).unwrap_or(0) as u32;
                        let account = match protocol.as_str() {
                            "vless" => {
                                let id = u
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let flow = u
                                    .get("flow")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let encryption = u
                                    .get("encryption")
                                    .and_then(Value::as_str)
                                    .unwrap_or("none")
                                    .to_owned();
                                let acc = VlessAccount {
                                    id,
                                    flow,
                                    encryption,
                                    testseed: Vec::new(),
                                };
                                TypedMessage {
                                    r#type: "xray.proxy.vless.Account".into(),
                                    value: acc.encode_to_vec().into(),
                                }
                            }
                            "trojan" => {
                                let password = u
                                    .get("password")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let acc = TrojanAccount { password };
                                TypedMessage {
                                    r#type: "xray.proxy.trojan.Account".into(),
                                    value: acc.encode_to_vec().into(),
                                }
                            }
                            "vmess" => {
                                let id = u
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let alter_id =
                                    u.get("alterId").and_then(Value::as_u64).unwrap_or(0) as u32;
                                let acc = VmessAccount {
                                    id,
                                    alter_id,
                                    tests_enabled: String::new(),
                                };
                                TypedMessage {
                                    r#type: "xray.proxy.vmess.Account".into(),
                                    value: acc.encode_to_vec().into(),
                                }
                            }
                            "shadowsocks" => {
                                let password = u
                                    .get("password")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let method = u
                                    .get("method")
                                    .and_then(Value::as_str)
                                    .map(str::to_ascii_lowercase)
                                    .unwrap_or_else(|| default_method.clone());
                                if method.starts_with("2022-") {
                                    let acc = Shadowsocks2022Account { key: password };
                                    TypedMessage {
                                        r#type: "xray.proxy.shadowsocks_2022.Account".into(),
                                        value: acc.encode_to_vec().into(),
                                    }
                                } else {
                                    let cipher_type = match method.as_str() {
                                        "aes-128-gcm" => CipherType::Aes128Gcm as i32,
                                        "aes-256-gcm" => CipherType::Aes256Gcm as i32,
                                        "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                                            CipherType::Chacha20Poly1305 as i32
                                        }
                                        "xchacha20-poly1305" | "xchacha20-ietf-poly1305" => {
                                            CipherType::Xchacha20Poly1305 as i32
                                        }
                                        _ => CipherType::Unknown as i32,
                                    };
                                    let acc = ShadowsocksAccount {
                                        password,
                                        cipher_type,
                                        iv_check: false,
                                    };
                                    TypedMessage {
                                        r#type: "xray.proxy.shadowsocks.Account".into(),
                                        value: acc.encode_to_vec().into(),
                                    }
                                }
                            }
                            "hysteria" => {
                                let auth = u
                                    .get("auth")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let acc = HysteriaAccount { auth };
                                TypedMessage {
                                    r#type: "xray.proxy.hysteria.Account".into(),
                                    value: acc.encode_to_vec().into(),
                                }
                            }
                            _ => continue,
                        };
                        outln!("add user: {email}");
                        let op = AddUserOperation {
                            user: Some(ProtocolUser {
                                level,
                                email,
                                account: Some(account),
                            }),
                        };
                        let res = grpc_unary::<AlterInboundRequest, RestartLoggerResponse>(
                            &shared.server,
                            "/xray.app.proxyman.command.HandlerService/AlterInbound",
                            &AlterInboundRequest {
                                tag: tag.to_owned(),
                                operation: Some(TypedMessage {
                                    r#type: "xray.app.proxyman.command.AddUserOperation".into(),
                                    value: op.encode_to_vec().into(),
                                }),
                            },
                            Duration::from_secs(shared.timeout_secs),
                        )
                        .await;
                        match res {
                            Ok(_) => {
                                outln!("result: ok");
                                total_added += 1;
                            }
                            Err(e) => outln!("{e}"),
                        }
                    }
                }
            }
            outln!("Added {total_added} user(s) in total.");
        }
        "sib" => {
            let ParsedArgs {
                shared,
                strs,
                bools,
                mut positional,
            } = parse_args(args, &["inbound", "outbound", "ruletag"], &["reset"])?;
            let inbound = get_str(&strs, "inbound");
            let outbound = get_str(&strs, "outbound");
            let rule_tag = {
                let r = get_str(&strs, "ruletag");
                if r.is_empty() {
                    "sourceIpBlock".to_owned()
                } else {
                    r
                }
            };
            let reset = get_bool(&bools, "reset");
            if positional.is_empty() {
                let raw = read_stdin_or_file("stdin:")?;
                positional.extend(raw.split_whitespace().map(str::to_owned));
            }
            let mut source_ip = Vec::with_capacity(positional.len());
            for entry in positional {
                let (ip_str, prefix) = if let Some((a, p)) = entry.split_once('/') {
                    let ip: IpAddr = a
                        .parse()
                        .map_err(|_| format!("invalid source IP/CIDR {entry:?}"))?;
                    let pref: u32 = p
                        .parse()
                        .map_err(|_| format!("invalid CIDR prefix in {entry:?}"))?;
                    (ip, pref)
                } else {
                    let ip: IpAddr = entry
                        .parse()
                        .map_err(|_| format!("invalid source IP {entry:?}"))?;
                    let pref = if ip.is_ipv4() { 32 } else { 128 };
                    (ip, pref)
                };
                let ip_bytes: Vec<u8> = match ip_str {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                source_ip.push(IpRuleProto {
                    geoip: None,
                    custom: Some(CidrProto {
                        ip: ip_bytes.into(),
                        prefix,
                    }),
                });
            }
            if reset {
                let _: RemoveRuleResponse = grpc_unary(
                    &shared.server,
                    "/xray.app.router.command.RoutingService/RemoveRule",
                    &RemoveRuleRequest {
                        rule_tag: rule_tag.clone(),
                    },
                    Duration::from_secs(shared.timeout_secs),
                )
                .await
                .map_err(|e| format!("failed to perform RemoveRule: {e}"))?;
                print_json(&json!({}));
            }
            let router_cfg = RouterConfigProto {
                domain_strategy: 0,
                rule: vec![RoutingRuleProto {
                    tag: outbound,
                    rule_tag,
                    inbound_tag: if inbound.is_empty() {
                        Vec::new()
                    } else {
                        vec![inbound]
                    },
                    source_ip,
                    ..Default::default()
                }],
                balancing_rule: Vec::new(),
                script: String::new(),
            };
            let _: AddRuleResponse = grpc_unary(
                &shared.server,
                "/xray.app.router.command.RoutingService/AddRule",
                &AddRuleRequest {
                    config: Some(TypedMessage {
                        r#type: "xray.app.router.Config".into(),
                        value: router_cfg.encode_to_vec().into(),
                    }),
                    should_append: true,
                },
                Duration::from_secs(shared.timeout_secs),
            )
            .await
            .map_err(|e| format!("failed to perform AddRule: {e}"))?;
            print_json(&json!({}));
        }
        other => {
            return Err(format!("{} api {other}: unknown command", program_name()));
        }
    }
    Ok(())
}
