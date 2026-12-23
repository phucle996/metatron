use std::fmt::Write as _;
use std::str::FromStr;

use metatron_core::{
    BitOpKind, FLAG_ANALYZE, FLAG_PERF, JobId, JobPriority, MetatronError, MtrOp, NamespaceMode,
    NamespaceSpec, NsId, PermMask, ReplicationMode, Result,
};
use metatron_observability::{ANALYZE_REPORT_WIRE_LEN, AnalyzeReport, SlowQueryEntry};
use metatron_wire::{
    BackupRunReq, BitCountReq, BitCountResp, BitGetReq, BitMaskReq, BitMaskResp, BitOpReq,
    BitOpResp, BitPosReq, BitPosResp, BitSetReq, BoolResp, CasReq, CasResp, ClusterJoinReq,
    ClusterLeaveReq, ClusterPromoteReq, ClusterSlotsResp, ClusterStatusResp, CtlFrame, CtlOp,
    HDelReq, HGetReq, HSetReq, IncrReq, IncrResp, KeyReq, LeaseAcquireReq, LeaseReleaseReq,
    LeaseRenewReq, LeaseResp, MtrFrame, NsCreateReq, NsDropReq, NsListResp, NsStatsResp, QAckReq,
    QAckResp, QDlqPeekReq, QDlqPeekResp, QDlqRequeueReq, QEnqueueReq, QEnqueueResp, QLeaseJobReq,
    QLeaseJobResp, QNackReq, QStatsReq, QStatsResp, RateLimitReq, RateLimitResp, ReplStatusResp,
    RestoreRunReq, SetReq, TouchReq, TtlResp, UserGrantReq, UserRevokeReq, ValueResp, WirePayload,
    ZAddReq, ZRangeReq, ZRangeResp, ZRemReq,
};

use crate::client::{CtlClient, MtrClient};

pub const DEFAULT_ADDR: &str = "127.0.0.1:7432";
pub const DEFAULT_UDS_PATH: &str = "/run/metatron/metatron.sock";
pub const DEFAULT_USER: &str = "root";
pub const DEFAULT_VISIBILITY_MS: u64 = 30_000;
pub const DEFAULT_MAX_RETRIES: u16 = 3;
pub const DEFAULT_DLQ_LIMIT: u32 = 10;

pub const USAGE: &str = "\
Usage: metatronctl [GLOBAL FLAGS] <COMMAND> [ARGS...]

Global flags:
  --addr <host:port>    TCP address (default: 127.0.0.1:7432)
  --uds <path>          Unix control socket path
  --ns <u32>            Namespace ID (default: 0)
  --user <str>          Username (default: root)
  --password <str>      Password
  --analyze             Attach shallow execution analysis
  --perf                Attach PMU performance analysis

Commands:
  ping
  status
  slowlog
  ns create <id> <name> --mode <ephemeral|durable> --ram-mb <u64> --default-ttl-ms <u64> [--repl-mode <none|async|semisync>] [--rf <u8>] [--partitions <u16>]
  ns drop <id> | ns list | ns stats
  cluster status | cluster slots | cluster join <node_id> <client_addr> <peer_addr> [--cores <u16>]
  cluster leave <node_id> | cluster promote <ns_id> <new_primary> [--partition <u16>] [--min-epoch <u64>] | repl status
  user grant <username> --ns <id> --perms <READ,WRITE,...> [--password <pw>]
  user revoke <username> --ns <id>
  kv get <key> | kv set <key> <val> [--ttl-ms <u64>] [--pinned] | kv del <key>
  kv cas <key> <new_val> [--expected <old>] [--ttl-ms <u64>]
  kv incr <key> <delta> [--ttl-ms <u64>] | kv ttl <key> | kv touch <key> <ttl_ms>
  rl check <key> --limit <u32> --window-ms <u64> [--cost <u32>]
  lease acquire <key> <owner> <ttl_ms>
  lease renew <key> <owner> <token> <ttl_ms>
  lease release <key> <owner> <token>
  hash get <key> <field> | hash set <key> <field> <val> [--ttl-ms <u64>] | hash del <key> <field>
  zset add <key> <score> <member> [--ttl-ms <u64>] | zset range <key> <start> <stop> | zset rem <key> <member>
  bit set <key> <offset> <0|1> [--ttl-ms <u64>] [--pinned] | bit get <key> <offset>
  bit count <key> [--start <i64>] [--end <i64>] | bit pos <key> <0|1> [--start <i64>] [--end <i64>]
  bit mask <key> <and|or|xor|not|andnot> <hex_mask> [--offset <u32>] [--ttl-ms <u64>] [--pinned]
  bit op <and|or|xor|not|andnot> <dst_key> <src_key>... [--ttl-ms <u64>] [--pinned]
  q enqueue <queue> <payload> [--dedup <key>] [--priority <high|normal|low>] [--delay-ms <u64>] [--max-retries <u16>]
  q lease <queue> [--visibility-ms <u64>]
  q ack <queue> <job_id> <fencing_token> [--result <val>] [--result-ttl-ms <u64>]
  q nack <queue> <job_id> <fencing_token> [--delay-ms <u64>]
  q dlq-peek <queue> [--limit <u32>] | q dlq-requeue <queue> <job_id> | q stats <queue>
  backup run <name> <target> [--ns <id>] | backup restore <source> [--ns <id>]";

#[derive(Debug, Clone, PartialEq)]
pub struct CliArgs {
    pub addr: String,
    pub uds: Option<String>,
    pub ns: u32,
    pub user: String,
    pub password: Option<String>,
    pub analyze: bool,
    pub perf: bool,
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Ping,
    Status,
    SlowLog,
    NsCreate(NsCreateReq),
    NsDrop(NsDropReq),
    NsList,
    NsStats,
    UserGrant(UserGrantReq),
    UserRevoke(UserRevokeReq),
    KvGet(KeyReq),
    KvSet(SetReq),
    KvDel(KeyReq),
    KvCas(CasReq),
    KvIncr(IncrReq),
    KvTtl(KeyReq),
    KvTouch(TouchReq),
    RlCheck(RateLimitReq),
    LeaseAcquire(LeaseAcquireReq),
    LeaseRenew(LeaseRenewReq),
    LeaseRelease(LeaseReleaseReq),
    HashGet(HGetReq),
    HashSet(HSetReq),
    HashDel(HDelReq),
    ZSetAdd(ZAddReq),
    ZSetRange(ZRangeReq),
    ZSetRem(ZRemReq),
    BitSet(BitSetReq),
    BitGet(BitGetReq),
    BitCount(BitCountReq),
    BitPos(BitPosReq),
    BitMask(BitMaskReq),
    BitOp(BitOpReq),
    QEnqueue(QEnqueueReq),
    QLease(QLeaseJobReq),
    QAck(QAckReq),
    QNack(QNackReq),
    QDlqPeek(QDlqPeekReq),
    QDlqRequeue(QDlqRequeueReq),
    QStats(QStatsReq),
    BackupRun(BackupRunReq),
    BackupRestore(RestoreRunReq),
    ClusterStatus,
    ClusterSlots,
    ClusterJoin(ClusterJoinReq),
    ClusterLeave(ClusterLeaveReq),
    ClusterPromote(ClusterPromoteReq),
    ReplStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireRequest {
    Mtr {
        op: MtrOp,
        flags: u32,
        payload: Vec<u8>,
    },
    Ctl {
        op: CtlOp,
        payload: Vec<u8>,
    },
}

impl CliArgs {
    pub fn request_flags(&self) -> u32 {
        let mut flags = 0u32;
        if self.analyze {
            flags |= FLAG_ANALYZE;
        }
        if self.perf {
            flags |= FLAG_PERF;
        }
        flags
    }

    pub fn compile(&self) -> Result<WireRequest> {
        let flags = self.request_flags();
        match &self.command {
            Command::Ping => Ok(WireRequest::Mtr {
                op: MtrOp::Ping,
                flags,
                payload: Vec::new(),
            }),
            Command::Status => Ok(WireRequest::Ctl {
                op: CtlOp::Status,
                payload: Vec::new(),
            }),
            Command::SlowLog => {
                if self.uds.is_some() {
                    Ok(WireRequest::Ctl {
                        op: CtlOp::SlowLog,
                        payload: Vec::new(),
                    })
                } else {
                    Ok(WireRequest::Mtr {
                        op: MtrOp::SlowLog,
                        flags,
                        payload: Vec::new(),
                    })
                }
            }
            Command::NsCreate(req) => mtr_req(MtrOp::NsCreate, flags, req),
            Command::NsDrop(req) => mtr_req(MtrOp::NsDrop, flags, req),
            Command::NsList => Ok(WireRequest::Mtr {
                op: MtrOp::NsList,
                flags,
                payload: Vec::new(),
            }),
            Command::NsStats => Ok(WireRequest::Mtr {
                op: MtrOp::NsStats,
                flags,
                payload: Vec::new(),
            }),
            Command::UserGrant(req) => mtr_req(MtrOp::UserGrant, flags, req),
            Command::UserRevoke(req) => mtr_req(MtrOp::UserRevoke, flags, req),
            Command::KvGet(req) => mtr_req(MtrOp::Get, flags, req),
            Command::KvSet(req) => mtr_req(MtrOp::Set, flags, req),
            Command::KvDel(req) => mtr_req(MtrOp::Del, flags, req),
            Command::KvCas(req) => mtr_req(MtrOp::Cas, flags, req),
            Command::KvIncr(req) => mtr_req(MtrOp::Incr, flags, req),
            Command::KvTtl(req) => mtr_req(MtrOp::Ttl, flags, req),
            Command::KvTouch(req) => mtr_req(MtrOp::Touch, flags, req),
            Command::RlCheck(req) => mtr_req(MtrOp::RateLimit, flags, req),
            Command::LeaseAcquire(req) => mtr_req(MtrOp::LeaseAcquire, flags, req),
            Command::LeaseRenew(req) => mtr_req(MtrOp::LeaseRenew, flags, req),
            Command::LeaseRelease(req) => mtr_req(MtrOp::LeaseRelease, flags, req),
            Command::HashGet(req) => mtr_req(MtrOp::HGet, flags, req),
            Command::HashSet(req) => mtr_req(MtrOp::HSet, flags, req),
            Command::HashDel(req) => mtr_req(MtrOp::HDel, flags, req),
            Command::ZSetAdd(req) => mtr_req(MtrOp::ZAdd, flags, req),
            Command::ZSetRange(req) => mtr_req(MtrOp::ZRange, flags, req),
            Command::ZSetRem(req) => mtr_req(MtrOp::ZRem, flags, req),
            Command::BitSet(req) => mtr_req(MtrOp::BitSet, flags, req),
            Command::BitGet(req) => mtr_req(MtrOp::BitGet, flags, req),
            Command::BitCount(req) => mtr_req(MtrOp::BitCount, flags, req),
            Command::BitPos(req) => mtr_req(MtrOp::BitPos, flags, req),
            Command::BitMask(req) => mtr_req(MtrOp::BitMask, flags, req),
            Command::BitOp(req) => mtr_req(MtrOp::BitOp, flags, req),
            Command::QEnqueue(req) => mtr_req(MtrOp::QEnqueue, flags, req),
            Command::QLease(req) => mtr_req(MtrOp::QLeaseJob, flags, req),
            Command::QAck(req) => mtr_req(MtrOp::QAck, flags, req),
            Command::QNack(req) => mtr_req(MtrOp::QNack, flags, req),
            Command::QDlqPeek(req) => mtr_req(MtrOp::QDlqPeek, flags, req),
            Command::QDlqRequeue(req) => mtr_req(MtrOp::QDlqRequeue, flags, req),
            Command::QStats(req) => mtr_req(MtrOp::QStats, flags, req),
            Command::BackupRun(req) => mtr_req(MtrOp::BackupRun, flags, req),
            Command::BackupRestore(req) => mtr_req(MtrOp::RestoreRun, flags, req),
            Command::ClusterStatus => Ok(WireRequest::Mtr {
                op: MtrOp::ClusterStatus,
                flags,
                payload: Vec::new(),
            }),
            Command::ClusterSlots => Ok(WireRequest::Mtr {
                op: MtrOp::ClusterSlots,
                flags,
                payload: Vec::new(),
            }),
            Command::ClusterJoin(req) => mtr_req(MtrOp::ClusterJoin, flags, req),
            Command::ClusterLeave(req) => mtr_req(MtrOp::ClusterLeave, flags, req),
            Command::ClusterPromote(req) => mtr_req(MtrOp::ClusterPromote, flags, req),
            Command::ReplStatus => Ok(WireRequest::Mtr {
                op: MtrOp::ReplStatus,
                flags,
                payload: Vec::new(),
            }),
        }
    }
}

fn mtr_req<T: WirePayload>(op: MtrOp, flags: u32, payload: &T) -> Result<WireRequest> {
    Ok(WireRequest::Mtr {
        op,
        flags,
        payload: payload.encode()?,
    })
}

pub fn parse_args<I, S>(iter: I) -> Result<CliArgs>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut cur = ArgCursor { args: &raw, pos: 0 };

    let mut addr = DEFAULT_ADDR.to_owned();
    let mut uds = None;
    let mut ns = 0u32;
    let mut user = DEFAULT_USER.to_owned();
    let mut password = None;
    let mut analyze = false;
    let mut perf = false;

    while let Some(arg) = cur.peek() {
        if !arg.starts_with("--") {
            break;
        }
        let (flag, inline) = split_flag(arg);
        match flag {
            "--addr" => addr = cur.take_flag("--addr", inline)?,
            "--uds" => uds = Some(cur.take_flag("--uds", inline)?),
            "--ns" => ns = parse_num(&cur.take_flag("--ns", inline)?, "--ns")?,
            "--user" => user = cur.take_flag("--user", inline)?,
            "--password" => password = Some(cur.take_flag("--password", inline)?),
            "--analyze" => {
                cur.take_bool_flag("--analyze", inline)?;
                analyze = true;
            }
            "--perf" => {
                cur.take_bool_flag("--perf", inline)?;
                perf = true;
            }
            _ => {
                return Err(MetatronError::InvalidArgument(format!(
                    "unknown global flag: {arg}"
                )));
            }
        }
    }

    let verb = cur.next_required("command")?;
    let command = match verb.as_str() {
        "ping" => {
            parse_trailing_probe_flags(&mut cur, &mut analyze, &mut perf)?;
            Command::Ping
        }
        "status" => {
            parse_trailing_probe_flags(&mut cur, &mut analyze, &mut perf)?;
            Command::Status
        }
        "slowlog" => {
            parse_trailing_probe_flags(&mut cur, &mut analyze, &mut perf)?;
            Command::SlowLog
        }
        "ns" => parse_ns(&mut cur, &mut analyze, &mut perf)?,
        "user" => parse_user(&mut cur, &mut analyze, &mut perf)?,
        "kv" => parse_kv(&mut cur, &mut analyze, &mut perf)?,
        "rl" => parse_rl(&mut cur, &mut analyze, &mut perf)?,
        "lease" => parse_lease(&mut cur, &mut analyze, &mut perf)?,
        "hash" => parse_hash(&mut cur, &mut analyze, &mut perf)?,
        "zset" => parse_zset(&mut cur, &mut analyze, &mut perf)?,
        "bit" => parse_bit(&mut cur, &mut analyze, &mut perf)?,
        "q" => parse_queue(&mut cur, &mut analyze, &mut perf)?,
        "backup" => parse_backup(&mut cur, &mut analyze, &mut perf)?,
        "cluster" => parse_cluster(&mut cur, &mut analyze, &mut perf)?,
        "repl" => parse_repl(&mut cur, &mut analyze, &mut perf)?,
        other => {
            return Err(MetatronError::InvalidArgument(format!(
                "unknown command: {other}"
            )));
        }
    };

    Ok(CliArgs {
        addr,
        uds,
        ns,
        user,
        password,
        analyze,
        perf,
        command,
    })
}

pub fn execute(cli: &CliArgs) -> Result<String> {
    match cli.compile()? {
        WireRequest::Mtr { op, flags, payload } => {
            let mut client = MtrClient::connect(&cli.addr)?;
            client.ns_id = cli.ns;
            if let Some(ref pass) = cli.password {
                client.authenticate(cli.ns, &cli.user, pass)?;
            }
            let resp = client.request(op, flags, &payload)?;
            format_mtr_response(&cli.command, &resp)
        }
        WireRequest::Ctl { op, payload } => {
            let uds_path = cli.uds.as_deref().unwrap_or(DEFAULT_UDS_PATH);
            let mut client = CtlClient::connect(uds_path)?;
            let resp = client.call(op, &payload)?;
            format_ctl_response(op, &resp)
        }
    }
}

pub fn format_mtr_response(cmd: &Command, frame: &MtrFrame) -> Result<String> {
    match cmd {
        Command::Ping => {
            let mut out = String::from("PONG");
            if frame.payload.len() == ANALYZE_REPORT_WIRE_LEN
                && frame.header.flags & (FLAG_ANALYZE | FLAG_PERF) != 0
            {
                append_analyze(&mut out, Some(&frame.payload))?;
            }
            Ok(out)
        }
        Command::Status => Ok(String::from_utf8_lossy(&frame.payload).into_owned()),
        Command::SlowLog => Ok(format_slowlog_payload(&frame.payload)),
        Command::NsList => {
            let resp = NsListResp::decode(&frame.payload)?;
            if resp.namespaces.is_empty() {
                return Ok("(empty)".into());
            }
            let mut out = String::new();
            for (idx, item) in resp.namespaces.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                write_ns_stats(&mut out, item);
            }
            Ok(out)
        }
        Command::NsStats => {
            let resp = NsStatsResp::decode(&frame.payload)?;
            let mut out = String::new();
            write_ns_stats(&mut out, &resp);
            Ok(out)
        }
        Command::NsCreate(_)
        | Command::NsDrop(_)
        | Command::UserGrant(_)
        | Command::UserRevoke(_)
        | Command::BackupRun(_)
        | Command::BackupRestore(_)
        | Command::ClusterJoin(_)
        | Command::ClusterLeave(_)
        | Command::ClusterPromote(_) => format_ok_or_bool(&frame.payload),
        Command::ClusterStatus => {
            let resp = ClusterStatusResp::decode(&frame.payload)?;
            let mut out = String::new();
            let _ = write!(
                out,
                "cluster_enabled={} node_id={} role={} term={} leader={:?} topology_epoch={} nodes={} durable_groups={}",
                resp.cluster_enabled,
                resp.node_id,
                resp.raft_role,
                resp.raft_term,
                resp.leader_id,
                resp.topology_epoch,
                resp.nodes.len(),
                resp.durable_groups.len()
            );
            for n in &resp.nodes {
                let _ = write!(
                    out,
                    "\nnode={} client={} peer={} cores={} alive={}",
                    n.node_id, n.client_addr, n.peer_addr, n.core_count, n.alive
                );
            }
            for g in &resp.durable_groups {
                let _ = write!(
                    out,
                    "\ndurable_ns={} part={} epoch={} primary={} replicas={:?} mode={:?} rf={}",
                    g.ns_id.0,
                    g.partition_id,
                    g.term_epoch,
                    g.primary_node,
                    g.replica_nodes,
                    g.replication_mode,
                    g.replication_factor
                );
            }
            Ok(out)
        }
        Command::ClusterSlots => {
            let resp = ClusterSlotsResp::decode(&frame.payload)?;
            Ok(format!(
                "topology_epoch={} slots={} nodes={} durable_routes={}",
                resp.topology_epoch,
                resp.slot_owners.len(),
                resp.nodes.len(),
                resp.durable_routes.len()
            ))
        }
        Command::ReplStatus => {
            let resp = ReplStatusResp::decode(&frame.payload)?;
            if resp.groups.is_empty() {
                return Ok(format!("node={} durable_groups=0", resp.node_id));
            }
            let mut out = format!("node={} durable_groups={}", resp.node_id, resp.groups.len());
            for g in &resp.groups {
                let _ = write!(
                    out,
                    "\nns={} part={} epoch={} role={} primary={} local_lsn={} peers={:?}",
                    g.ns_id.0,
                    g.partition_id,
                    g.term_epoch,
                    g.role,
                    g.primary_node,
                    g.local_lsn,
                    g.peer_lsns
                );
            }
            Ok(out)
        }
        Command::KvGet(_) | Command::HashGet(_) => {
            let resp = ValueResp::decode(&frame.payload)?;
            let mut out = match resp.value {
                Some(v) => format_bytes(&v),
                None => "(nil)".into(),
            };
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::KvSet(_)
        | Command::KvDel(_)
        | Command::KvTouch(_)
        | Command::HashSet(_)
        | Command::HashDel(_)
        | Command::ZSetAdd(_)
        | Command::ZSetRem(_)
        | Command::QNack(_)
        | Command::QDlqRequeue(_) => {
            if frame.payload.is_empty() {
                return Ok("OK".into());
            }
            let resp = BoolResp::decode(&frame.payload)?;
            let mut out = if resp.ok { "OK".into() } else { "FALSE".into() };
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::KvCas(_) => {
            let resp = CasResp::decode(&frame.payload)?;
            let mut out = format!("swapped={}", resp.swapped);
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::KvIncr(_) => {
            let resp = IncrResp::decode(&frame.payload)?;
            let mut out = resp.value.to_string();
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::KvTtl(_) => {
            let resp = TtlResp::decode(&frame.payload)?;
            Ok(resp.ttl_ms.to_string())
        }
        Command::RlCheck(_) => {
            let resp = RateLimitResp::decode(&frame.payload)?;
            let mut out = format!(
                "allowed={} remaining={} retry_after_ms={}",
                resp.allowed, resp.remaining, resp.retry_after_ms
            );
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::LeaseAcquire(_) | Command::LeaseRenew(_) => {
            let resp = LeaseResp::decode(&frame.payload)?;
            let mut out = format!(
                "acquired={} fencing_token={}",
                resp.acquired, resp.fencing_token
            );
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::LeaseRelease(_) => {
            if frame.payload.is_empty() {
                return Ok("OK".into());
            }
            if let Ok(resp) = BoolResp::decode(&frame.payload) {
                let mut out = if resp.ok { "OK".into() } else { "FALSE".into() };
                append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
                return Ok(out);
            }
            let resp = LeaseResp::decode(&frame.payload)?;
            let mut out = format!(
                "acquired={} fencing_token={}",
                resp.acquired, resp.fencing_token
            );
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::ZSetRange(_) => {
            let resp = ZRangeResp::decode(&frame.payload)?;
            let mut out = String::new();
            if resp.items.is_empty() {
                out.push_str("(empty)");
            } else {
                for (idx, (member, score)) in resp.items.iter().enumerate() {
                    if idx > 0 {
                        out.push('\n');
                    }
                    let _ = write!(out, "{}\t{score}", format_bytes(member));
                }
            }
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::BitSet(_) | Command::BitGet(_) => {
            let resp = BoolResp::decode(&frame.payload)?;
            let mut out = if resp.ok { "1".into() } else { "0".into() };
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::BitCount(_) => {
            let resp = BitCountResp::decode(&frame.payload)?;
            let mut out = resp.count.to_string();
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::BitPos(_) => {
            let resp = BitPosResp::decode(&frame.payload)?;
            let mut out = resp.pos.to_string();
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::BitMask(_) => {
            let resp = BitMaskResp::decode(&frame.payload)?;
            let mut out = format!(
                "previous={} current={} popcount={}",
                encode_hex(&resp.previous),
                encode_hex(&resp.current),
                resp.popcount
            );
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::BitOp(_) => {
            let resp = BitOpResp::decode(&frame.payload)?;
            let mut out = format!("byte_len={} popcount={}", resp.byte_len, resp.popcount);
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::QEnqueue(_) => {
            let resp = QEnqueueResp::decode(&frame.payload)?;
            let mut out = format!(
                "job_id={} dedup_cache_hit={}",
                resp.job_id.0, resp.dedup_cache_hit
            );
            if let Some(ref cached) = resp.cached_result {
                let _ = write!(out, " cached_result={}", format_bytes(cached));
            }
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::QLease(_) => {
            let resp = QLeaseJobResp::decode(&frame.payload)?;
            let mut out = match resp.job_id {
                Some(job_id) => {
                    let mut line = format!(
                        "job_id={} fencing_token={} attempts={} payload={}",
                        job_id.0,
                        resp.fencing_token,
                        resp.attempts,
                        format_bytes(&resp.payload)
                    );
                    if let Some(ref dedup) = resp.dedup_key {
                        let _ = write!(line, " dedup={}", format_bytes(dedup));
                    }
                    line
                }
                None => "(empty)".into(),
            };
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::QAck(_) => {
            let resp = QAckResp::decode(&frame.payload)?;
            let mut out = format!(
                "ok={} cache_skipped_pressure={}",
                resp.ok, resp.cache_skipped_pressure
            );
            append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
            Ok(out)
        }
        Command::QDlqPeek(_) => {
            let resp = QDlqPeekResp::decode(&frame.payload)?;
            if resp.items.is_empty() {
                return Ok("(empty)".into());
            }
            let mut out = String::new();
            for (idx, item) in resp.items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                let _ = write!(
                    out,
                    "job_id={} attempts={} payload={}",
                    item.job_id.0,
                    item.attempts,
                    format_bytes(&item.payload)
                );
            }
            Ok(out)
        }
        Command::QStats(_) => {
            let resp = QStatsResp::decode(&frame.payload)?;
            Ok(format!(
                "ready_high={} ready_normal={} ready_low={} delayed={} inflight={} dlq={} queue_ram_used={} queue_ram_limit={}",
                resp.ready_high,
                resp.ready_normal,
                resp.ready_low,
                resp.delayed,
                resp.inflight,
                resp.dlq,
                resp.queue_ram_used,
                resp.queue_ram_limit
            ))
        }
    }
}

pub fn format_ctl_response(op: CtlOp, frame: &CtlFrame) -> Result<String> {
    match op {
        CtlOp::SlowLog => Ok(format_slowlog_payload(&frame.payload)),
        CtlOp::NsList => {
            if let Ok(resp) = NsListResp::decode(&frame.payload) {
                if resp.namespaces.is_empty() {
                    return Ok("(empty)".into());
                }
                let mut out = String::new();
                for (idx, item) in resp.namespaces.iter().enumerate() {
                    if idx > 0 {
                        out.push('\n');
                    }
                    write_ns_stats(&mut out, item);
                }
                return Ok(out);
            }
            Ok(String::from_utf8_lossy(&frame.payload).into_owned())
        }
        CtlOp::Status | CtlOp::Backup | CtlOp::Restore | CtlOp::Shutdown => {
            if frame.payload.is_empty() {
                Ok("OK".into())
            } else {
                Ok(String::from_utf8_lossy(&frame.payload).into_owned())
            }
        }
    }
}

struct ArgCursor<'a> {
    args: &'a [String],
    pos: usize,
}

impl<'a> ArgCursor<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.args.get(self.pos).map(String::as_str)
    }

    fn next_required(&mut self, label: &str) -> Result<String> {
        let Some(val) = self.args.get(self.pos) else {
            return Err(MetatronError::InvalidArgument(format!(
                "missing required argument: {label}"
            )));
        };
        self.pos += 1;
        Ok(val.clone())
    }

    fn take_flag(&mut self, flag: &str, inline: Option<&str>) -> Result<String> {
        self.pos += 1;
        match inline {
            Some(v) => Ok(v.to_owned()),
            None => self.next_required(flag),
        }
    }

    fn take_bool_flag(&mut self, flag: &str, inline: Option<&str>) -> Result<()> {
        if inline.is_some() {
            return Err(MetatronError::InvalidArgument(format!(
                "flag {flag} does not take a value"
            )));
        }
        self.pos += 1;
        Ok(())
    }
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (arg, None),
    }
}

fn parse_num<T: FromStr>(raw: &str, label: &str) -> Result<T> {
    raw.parse::<T>().map_err(|_| {
        MetatronError::InvalidArgument(format!("invalid numeric value for {label}: {raw}"))
    })
}

fn try_probe_flag(
    cur: &mut ArgCursor<'_>,
    flag: &str,
    inline: Option<&str>,
    analyze: &mut bool,
    perf: &mut bool,
) -> Result<bool> {
    match flag {
        "--analyze" => {
            cur.take_bool_flag("--analyze", inline)?;
            *analyze = true;
            Ok(true)
        }
        "--perf" => {
            cur.take_bool_flag("--perf", inline)?;
            *perf = true;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_trailing_probe_flags(
    cur: &mut ArgCursor<'_>,
    analyze: &mut bool,
    perf: &mut bool,
) -> Result<()> {
    while let Some(arg) = cur.peek() {
        let (flag, inline) = split_flag(arg);
        if !try_probe_flag(cur, flag, inline, analyze, perf)? {
            return Err(MetatronError::InvalidArgument(format!(
                "unexpected argument: {arg}"
            )));
        }
    }
    Ok(())
}

fn parse_ns(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("ns subcommand")?;
    match sub.as_str() {
        "create" => {
            let id = parse_num::<u32>(&cur.next_required("id")?, "id")?;
            let name = cur.next_required("name")?;
            let mut mode = None;
            let mut ram_mb = None;
            let mut default_ttl_ms = None;
            let mut replication_mode = ReplicationMode::None;
            let mut replication_factor = 1u8;
            let mut durable_partitions = 1u16;

            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--mode" => {
                        let raw = cur.take_flag("--mode", inline)?;
                        mode = Some(match raw.to_ascii_lowercase().as_str() {
                            "ephemeral" => NamespaceMode::Ephemeral,
                            "durable" => NamespaceMode::Durable,
                            _ => {
                                return Err(MetatronError::InvalidArgument(format!(
                                    "invalid --mode '{raw}' (expected ephemeral|durable)"
                                )));
                            }
                        });
                    }
                    "--ram-mb" => {
                        ram_mb = Some(parse_num::<u64>(
                            &cur.take_flag("--ram-mb", inline)?,
                            "--ram-mb",
                        )?);
                    }
                    "--default-ttl-ms" => {
                        default_ttl_ms = Some(parse_num::<u64>(
                            &cur.take_flag("--default-ttl-ms", inline)?,
                            "--default-ttl-ms",
                        )?);
                    }
                    "--repl-mode" => {
                        let raw = cur.take_flag("--repl-mode", inline)?;
                        replication_mode = match raw.to_ascii_lowercase().as_str() {
                            "none" => ReplicationMode::None,
                            "async" => ReplicationMode::Async,
                            "semisync" => ReplicationMode::SemiSync,
                            _ => {
                                return Err(MetatronError::InvalidArgument(format!(
                                    "invalid --repl-mode '{raw}' (expected none|async|semisync)"
                                )));
                            }
                        };
                    }
                    "--rf" => {
                        replication_factor =
                            parse_num::<u8>(&cur.take_flag("--rf", inline)?, "--rf")?.max(1);
                    }
                    "--partitions" => {
                        durable_partitions = parse_num::<u16>(
                            &cur.take_flag("--partitions", inline)?,
                            "--partitions",
                        )?
                        .max(1);
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for ns create: {arg}"
                        )));
                    }
                }
            }

            let mode = mode.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --mode".into())
            })?;
            let ram_mb = ram_mb.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --ram-mb".into())
            })?;
            let default_ttl_ms = default_ttl_ms.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --default-ttl-ms".into())
            })?;
            let ram_limit_bytes = ram_mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| MetatronError::InvalidArgument("--ram-mb overflow".into()))?;
            let spec = NamespaceSpec {
                ns_id: NsId(id),
                name,
                mode,
                ram_limit_bytes,
                default_ttl_ms,
            };
            spec.validate()?;
            Ok(Command::NsCreate(NsCreateReq {
                spec,
                replication_mode,
                replication_factor,
                durable_partitions,
            }))
        }
        "drop" => {
            let id = parse_num::<u32>(&cur.next_required("id")?, "id")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::NsDrop(NsDropReq { ns_id: NsId(id) }))
        }
        "list" => {
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::NsList)
        }
        "stats" => {
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::NsStats)
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown ns subcommand: {other}"
        ))),
    }
}

fn parse_user(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("user subcommand")?;
    match sub.as_str() {
        "grant" => {
            let username = cur.next_required("username")?;
            let mut ns_id = None;
            let mut perms = None;
            let mut password = None;

            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ns" => {
                        ns_id = Some(NsId(parse_num::<u32>(
                            &cur.take_flag("--ns", inline)?,
                            "--ns",
                        )?));
                    }
                    "--perms" => {
                        let raw = cur.take_flag("--perms", inline)?;
                        perms = Some(parse_perms(&raw)?);
                    }
                    "--password" => {
                        password = Some(cur.take_flag("--password", inline)?);
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for user grant: {arg}"
                        )));
                    }
                }
            }

            let ns_id = ns_id.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --ns".into())
            })?;
            let perms = perms.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --perms".into())
            })?;
            Ok(Command::UserGrant(UserGrantReq {
                username,
                password,
                ns_id,
                perms,
            }))
        }
        "revoke" => {
            let username = cur.next_required("username")?;
            let mut ns_id = None;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ns" => {
                        ns_id = Some(NsId(parse_num::<u32>(
                            &cur.take_flag("--ns", inline)?,
                            "--ns",
                        )?));
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for user revoke: {arg}"
                        )));
                    }
                }
            }
            let ns_id = ns_id.ok_or_else(|| {
                MetatronError::InvalidArgument("missing required flag --ns".into())
            })?;
            Ok(Command::UserRevoke(UserRevokeReq { username, ns_id }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown user subcommand: {other}"
        ))),
    }
}

fn parse_kv(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("kv subcommand")?;
    match sub.as_str() {
        "get" => {
            let key = cur.next_required("key")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::KvGet(KeyReq { key }))
        }
        "set" => {
            let key = cur.next_required("key")?.into_bytes();
            let value = cur.next_required("value")?.into_bytes();
            let mut ttl_ms = 0u64;
            let mut pinned = false;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    "--pinned" => {
                        cur.take_bool_flag("--pinned", inline)?;
                        pinned = true;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for kv set: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::KvSet(SetReq {
                key,
                value,
                ttl_ms,
                pinned,
            }))
        }
        "del" => {
            let key = cur.next_required("key")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::KvDel(KeyReq { key }))
        }
        "cas" => {
            let key = cur.next_required("key")?.into_bytes();
            let new_value = cur.next_required("new_val")?.into_bytes();
            let mut expected = None;
            let mut ttl_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--expected" => {
                        expected = Some(cur.take_flag("--expected", inline)?.into_bytes());
                    }
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for kv cas: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::KvCas(CasReq {
                key,
                expected,
                new_value,
                ttl_ms,
            }))
        }
        "incr" => {
            let key = cur.next_required("key")?.into_bytes();
            let delta = parse_num::<i64>(&cur.next_required("delta")?, "delta")?;
            let mut ttl_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for kv incr: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::KvIncr(IncrReq { key, delta, ttl_ms }))
        }
        "ttl" => {
            let key = cur.next_required("key")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::KvTtl(KeyReq { key }))
        }
        "touch" => {
            let key = cur.next_required("key")?.into_bytes();
            let ttl_ms = parse_num::<u64>(&cur.next_required("ttl_ms")?, "ttl_ms")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::KvTouch(TouchReq { key, ttl_ms }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown kv subcommand: {other}"
        ))),
    }
}

fn parse_rl(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("rl subcommand")?;
    if sub != "check" {
        return Err(MetatronError::InvalidArgument(format!(
            "unknown rl subcommand: {sub}"
        )));
    }
    let key = cur.next_required("key")?.into_bytes();
    let mut limit = None;
    let mut window_ms = None;
    let mut cost = 1u32;

    while let Some(arg) = cur.peek() {
        let (flag, inline) = split_flag(arg);
        if try_probe_flag(cur, flag, inline, analyze, perf)? {
            continue;
        }
        match flag {
            "--limit" => {
                limit = Some(parse_num::<u32>(
                    &cur.take_flag("--limit", inline)?,
                    "--limit",
                )?);
            }
            "--window-ms" => {
                window_ms = Some(parse_num::<u64>(
                    &cur.take_flag("--window-ms", inline)?,
                    "--window-ms",
                )?);
            }
            "--cost" => {
                cost = parse_num(&cur.take_flag("--cost", inline)?, "--cost")?;
            }
            _ => {
                return Err(MetatronError::InvalidArgument(format!(
                    "unexpected argument for rl check: {arg}"
                )));
            }
        }
    }

    let limit = limit
        .ok_or_else(|| MetatronError::InvalidArgument("missing required flag --limit".into()))?;
    let window_ms = window_ms.ok_or_else(|| {
        MetatronError::InvalidArgument("missing required flag --window-ms".into())
    })?;
    Ok(Command::RlCheck(RateLimitReq {
        key,
        limit,
        window_ms,
        cost,
    }))
}

fn parse_lease(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("lease subcommand")?;
    match sub.as_str() {
        "acquire" => {
            let key = cur.next_required("key")?.into_bytes();
            let owner = cur.next_required("owner")?.into_bytes();
            let ttl_ms = parse_num::<u64>(&cur.next_required("ttl_ms")?, "ttl_ms")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::LeaseAcquire(LeaseAcquireReq {
                key,
                owner,
                ttl_ms,
            }))
        }
        "renew" => {
            let key = cur.next_required("key")?.into_bytes();
            let owner = cur.next_required("owner")?.into_bytes();
            let fencing_token = parse_num::<u64>(&cur.next_required("token")?, "token")?;
            let ttl_ms = parse_num::<u64>(&cur.next_required("ttl_ms")?, "ttl_ms")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::LeaseRenew(LeaseRenewReq {
                key,
                owner,
                fencing_token,
                ttl_ms,
            }))
        }
        "release" => {
            let key = cur.next_required("key")?.into_bytes();
            let owner = cur.next_required("owner")?.into_bytes();
            let fencing_token = parse_num::<u64>(&cur.next_required("token")?, "token")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::LeaseRelease(LeaseReleaseReq {
                key,
                owner,
                fencing_token,
            }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown lease subcommand: {other}"
        ))),
    }
}

fn parse_hash(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("hash subcommand")?;
    match sub.as_str() {
        "get" => {
            let key = cur.next_required("key")?.into_bytes();
            let field = cur.next_required("field")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::HashGet(HGetReq { key, field }))
        }
        "set" => {
            let key = cur.next_required("key")?.into_bytes();
            let field = cur.next_required("field")?.into_bytes();
            let value = cur.next_required("val")?.into_bytes();
            let mut ttl_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for hash set: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::HashSet(HSetReq {
                key,
                field,
                value,
                ttl_ms,
            }))
        }
        "del" => {
            let key = cur.next_required("key")?.into_bytes();
            let field = cur.next_required("field")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::HashDel(HDelReq { key, field }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown hash subcommand: {other}"
        ))),
    }
}

fn parse_zset(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("zset subcommand")?;
    match sub.as_str() {
        "add" => {
            let key = cur.next_required("key")?.into_bytes();
            let score = parse_num::<f64>(&cur.next_required("score")?, "score")?;
            if !score.is_finite() {
                return Err(MetatronError::InvalidArgument(
                    "zset score must be finite".into(),
                ));
            }
            let member = cur.next_required("member")?.into_bytes();
            let mut ttl_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for zset add: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::ZSetAdd(ZAddReq {
                key,
                score,
                member,
                ttl_ms,
            }))
        }
        "range" => {
            let key = cur.next_required("key")?.into_bytes();
            let start = parse_num::<i32>(&cur.next_required("start")?, "start")?;
            let stop = parse_num::<i32>(&cur.next_required("stop")?, "stop")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ZSetRange(ZRangeReq { key, start, stop }))
        }
        "rem" => {
            let key = cur.next_required("key")?.into_bytes();
            let member = cur.next_required("member")?.into_bytes();
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ZSetRem(ZRemReq { key, member }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown zset subcommand: {other}"
        ))),
    }
}

fn parse_queue(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("q subcommand")?;
    match sub.as_str() {
        "enqueue" => {
            let queue = cur.next_required("queue")?;
            let payload = cur.next_required("payload")?.into_bytes();
            let mut dedup_key = None;
            let mut priority = JobPriority::Normal;
            let mut delay_ms = 0u64;
            let mut max_retries = DEFAULT_MAX_RETRIES;

            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--dedup" => {
                        dedup_key = Some(cur.take_flag("--dedup", inline)?.into_bytes());
                    }
                    "--priority" => {
                        let raw = cur.take_flag("--priority", inline)?;
                        priority = match raw.to_ascii_lowercase().as_str() {
                            "high" => JobPriority::High,
                            "normal" => JobPriority::Normal,
                            "low" => JobPriority::Low,
                            _ => {
                                return Err(MetatronError::InvalidArgument(format!(
                                    "invalid --priority '{raw}' (expected high|normal|low)"
                                )));
                            }
                        };
                    }
                    "--delay-ms" => {
                        delay_ms = parse_num(&cur.take_flag("--delay-ms", inline)?, "--delay-ms")?;
                    }
                    "--max-retries" => {
                        max_retries =
                            parse_num(&cur.take_flag("--max-retries", inline)?, "--max-retries")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for q enqueue: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::QEnqueue(QEnqueueReq {
                queue,
                dedup_key,
                priority,
                delay_ms,
                max_retries,
                payload,
            }))
        }
        "lease" => {
            let queue = cur.next_required("queue")?;
            let mut visibility_ms = DEFAULT_VISIBILITY_MS;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--visibility-ms" => {
                        visibility_ms = parse_num(
                            &cur.take_flag("--visibility-ms", inline)?,
                            "--visibility-ms",
                        )?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for q lease: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::QLease(QLeaseJobReq {
                queue,
                visibility_ms,
            }))
        }
        "ack" => {
            let queue = cur.next_required("queue")?;
            let job_id = JobId(parse_num::<u64>(&cur.next_required("job_id")?, "job_id")?);
            let fencing_token =
                parse_num::<u64>(&cur.next_required("fencing_token")?, "fencing_token")?;
            let mut result = None;
            let mut result_ttl_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--result" => {
                        result = Some(cur.take_flag("--result", inline)?.into_bytes());
                    }
                    "--result-ttl-ms" => {
                        result_ttl_ms = parse_num(
                            &cur.take_flag("--result-ttl-ms", inline)?,
                            "--result-ttl-ms",
                        )?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for q ack: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::QAck(QAckReq {
                queue,
                job_id,
                fencing_token,
                result,
                result_ttl_ms,
            }))
        }
        "nack" => {
            let queue = cur.next_required("queue")?;
            let job_id = JobId(parse_num::<u64>(&cur.next_required("job_id")?, "job_id")?);
            let fencing_token =
                parse_num::<u64>(&cur.next_required("fencing_token")?, "fencing_token")?;
            let mut requeue_delay_ms = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--delay-ms" => {
                        requeue_delay_ms =
                            parse_num(&cur.take_flag("--delay-ms", inline)?, "--delay-ms")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for q nack: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::QNack(QNackReq {
                queue,
                job_id,
                fencing_token,
                requeue_delay_ms,
            }))
        }
        "dlq-peek" => {
            let queue = cur.next_required("queue")?;
            let mut limit = DEFAULT_DLQ_LIMIT;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--limit" => {
                        limit = parse_num(&cur.take_flag("--limit", inline)?, "--limit")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for q dlq-peek: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::QDlqPeek(QDlqPeekReq { queue, limit }))
        }
        "dlq-requeue" => {
            let queue = cur.next_required("queue")?;
            let job_id = JobId(parse_num::<u64>(&cur.next_required("job_id")?, "job_id")?);
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::QDlqRequeue(QDlqRequeueReq { queue, job_id }))
        }
        "stats" => {
            let queue = cur.next_required("queue")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::QStats(QStatsReq { queue }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown q subcommand: {other}"
        ))),
    }
}

fn parse_bit_value(raw: &str) -> Result<bool> {
    match raw {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(MetatronError::InvalidArgument(format!(
            "invalid bit value '{raw}' (expected 0 or 1)"
        ))),
    }
}

fn parse_hex_bytes(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if !trimmed.len().is_multiple_of(2) {
        return Err(MetatronError::InvalidArgument(format!(
            "hex mask '{raw}' must have an even number of hex digits"
        )));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MetatronError::InvalidArgument(format!(
            "invalid hex character '{}'",
            b as char
        ))),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

fn parse_bit(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("bit subcommand")?;
    match sub.as_str() {
        "set" => {
            let key = cur.next_required("key")?.into_bytes();
            let bit_offset = parse_num::<u64>(&cur.next_required("offset")?, "offset")?;
            let value = parse_bit_value(&cur.next_required("bit")?)?;
            let mut ttl_ms = 0u64;
            let mut pinned = false;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    "--pinned" => {
                        cur.take_bool_flag("--pinned", inline)?;
                        pinned = true;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for bit set: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BitSet(BitSetReq {
                key,
                bit_offset,
                value,
                ttl_ms,
                pinned,
            }))
        }
        "get" => {
            let key = cur.next_required("key")?.into_bytes();
            let bit_offset = parse_num::<u64>(&cur.next_required("offset")?, "offset")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::BitGet(BitGetReq { key, bit_offset }))
        }
        "count" => {
            let key = cur.next_required("key")?.into_bytes();
            let mut start_byte = 0i64;
            let mut end_byte = -1i64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--start" => {
                        start_byte = parse_num(&cur.take_flag("--start", inline)?, "--start")?;
                    }
                    "--end" => {
                        end_byte = parse_num(&cur.take_flag("--end", inline)?, "--end")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for bit count: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BitCount(BitCountReq {
                key,
                start_byte,
                end_byte,
            }))
        }
        "pos" => {
            let key = cur.next_required("key")?.into_bytes();
            let bit = parse_bit_value(&cur.next_required("bit")?)?;
            let mut start_byte = 0i64;
            let mut end_byte = -1i64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--start" => {
                        start_byte = parse_num(&cur.take_flag("--start", inline)?, "--start")?;
                    }
                    "--end" => {
                        end_byte = parse_num(&cur.take_flag("--end", inline)?, "--end")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for bit pos: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BitPos(BitPosReq {
                key,
                bit,
                start_byte,
                end_byte,
            }))
        }
        "mask" => {
            let key = cur.next_required("key")?.into_bytes();
            let op = BitOpKind::from_name(&cur.next_required("op")?)?;
            let mask = parse_hex_bytes(&cur.next_required("hex_mask")?)?;
            let mut byte_offset = 0u32;
            let mut ttl_ms = 0u64;
            let mut pinned = false;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--offset" => {
                        byte_offset = parse_num(&cur.take_flag("--offset", inline)?, "--offset")?;
                    }
                    "--ttl-ms" => {
                        ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                    }
                    "--pinned" => {
                        cur.take_bool_flag("--pinned", inline)?;
                        pinned = true;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for bit mask: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BitMask(BitMaskReq {
                key,
                byte_offset,
                op,
                mask,
                ttl_ms,
                pinned,
            }))
        }
        "op" => {
            let op = BitOpKind::from_name(&cur.next_required("op")?)?;
            let dst_key = cur.next_required("dst_key")?.into_bytes();
            let mut src_keys = Vec::new();
            let mut ttl_ms = 0u64;
            let mut pinned = false;
            while let Some(arg) = cur.peek() {
                if arg.starts_with("--") {
                    let (flag, inline) = split_flag(arg);
                    if try_probe_flag(cur, flag, inline, analyze, perf)? {
                        continue;
                    }
                    match flag {
                        "--ttl-ms" => {
                            ttl_ms = parse_num(&cur.take_flag("--ttl-ms", inline)?, "--ttl-ms")?;
                        }
                        "--pinned" => {
                            cur.take_bool_flag("--pinned", inline)?;
                            pinned = true;
                        }
                        _ => {
                            return Err(MetatronError::InvalidArgument(format!(
                                "unexpected argument for bit op: {arg}"
                            )));
                        }
                    }
                } else {
                    src_keys.push(cur.next_required("src_key")?.into_bytes());
                }
            }
            if src_keys.is_empty() {
                return Err(MetatronError::InvalidArgument(
                    "bit op requires at least one source key".into(),
                ));
            }
            Ok(Command::BitOp(BitOpReq {
                op,
                dst_key,
                src_keys,
                ttl_ms,
                pinned,
            }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown bit subcommand: {other}"
        ))),
    }
}

fn parse_backup(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("backup subcommand")?;
    match sub.as_str() {
        "run" => {
            let name = cur.next_required("name")?;
            let target = cur.next_required("target")?;
            let mut ns_id = None;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ns" => {
                        ns_id = Some(NsId(parse_num::<u32>(
                            &cur.take_flag("--ns", inline)?,
                            "--ns",
                        )?));
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for backup run: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BackupRun(BackupRunReq {
                name,
                target,
                ns_id,
            }))
        }
        "restore" => {
            let source = cur.next_required("source")?;
            let mut ns_id = None;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--ns" => {
                        ns_id = Some(NsId(parse_num::<u32>(
                            &cur.take_flag("--ns", inline)?,
                            "--ns",
                        )?));
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for backup restore: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::BackupRestore(RestoreRunReq { source, ns_id }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown backup subcommand: {other}"
        ))),
    }
}

fn parse_cluster(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("cluster subcommand")?;
    match sub.as_str() {
        "status" => {
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ClusterStatus)
        }
        "slots" => {
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ClusterSlots)
        }
        "join" => {
            let node_id = parse_num::<u32>(&cur.next_required("node_id")?, "node_id")?;
            let client_addr = cur.next_required("client_addr")?;
            let peer_addr = cur.next_required("peer_addr")?;
            let mut core_count = 1u16;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--cores" => {
                        core_count =
                            parse_num::<u16>(&cur.take_flag("--cores", inline)?, "--cores")?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for cluster join: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::ClusterJoin(ClusterJoinReq {
                node_id,
                client_addr,
                peer_addr,
                core_count,
            }))
        }
        "leave" => {
            let node_id = parse_num::<u32>(&cur.next_required("node_id")?, "node_id")?;
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ClusterLeave(ClusterLeaveReq { node_id }))
        }
        "promote" => {
            let ns_id = NsId(parse_num::<u32>(&cur.next_required("ns_id")?, "ns_id")?);
            let new_primary = parse_num::<u32>(&cur.next_required("new_primary")?, "new_primary")?;
            let mut partition_id = 0u16;
            let mut min_epoch = 0u64;
            while let Some(arg) = cur.peek() {
                let (flag, inline) = split_flag(arg);
                if try_probe_flag(cur, flag, inline, analyze, perf)? {
                    continue;
                }
                match flag {
                    "--partition" => {
                        partition_id = parse_num::<u16>(
                            &cur.take_flag("--partition", inline)?,
                            "--partition",
                        )?;
                    }
                    "--min-epoch" => {
                        min_epoch = parse_num::<u64>(
                            &cur.take_flag("--min-epoch", inline)?,
                            "--min-epoch",
                        )?;
                    }
                    _ => {
                        return Err(MetatronError::InvalidArgument(format!(
                            "unexpected argument for cluster promote: {arg}"
                        )));
                    }
                }
            }
            Ok(Command::ClusterPromote(ClusterPromoteReq {
                ns_id,
                partition_id,
                new_primary,
                min_epoch,
            }))
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown cluster subcommand: {other}"
        ))),
    }
}

fn parse_repl(cur: &mut ArgCursor<'_>, analyze: &mut bool, perf: &mut bool) -> Result<Command> {
    let sub = cur.next_required("repl subcommand")?;
    match sub.as_str() {
        "status" => {
            parse_trailing_probe_flags(cur, analyze, perf)?;
            Ok(Command::ReplStatus)
        }
        other => Err(MetatronError::InvalidArgument(format!(
            "unknown repl subcommand: {other}"
        ))),
    }
}

fn parse_perms(raw: &str) -> Result<PermMask> {
    let mut mask = PermMask::NONE;
    let mut count = 0usize;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        mask = mask.union(PermMask::from_name(trimmed)?);
        count += 1;
    }
    if count == 0 {
        return Err(MetatronError::InvalidArgument(
            "--perms must specify at least one permission".into(),
        ));
    }
    Ok(mask)
}

fn append_analyze(out: &mut String, raw: Option<&[u8]>) -> Result<()> {
    let Some(bytes) = raw else {
        return Ok(());
    };
    let report = AnalyzeReport::decode(bytes)?;
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&report.format_text());
    Ok(())
}

fn format_ok_or_bool(payload: &[u8]) -> Result<String> {
    if payload.is_empty() {
        return Ok("OK".into());
    }
    if let Ok(resp) = BoolResp::decode(payload) {
        let mut out = if resp.ok { "OK".into() } else { "FALSE".into() };
        append_analyze(&mut out, resp.analyze_bytes.as_deref())?;
        return Ok(out);
    }
    Ok(String::from_utf8_lossy(payload).into_owned())
}

fn write_ns_stats(out: &mut String, item: &NsStatsResp) {
    let mode = match item.spec.mode {
        NamespaceMode::Ephemeral => "ephemeral",
        NamespaceMode::Durable => "durable",
    };
    let _ = write!(
        out,
        "ns={} name={} mode={mode} used_bytes={} limit_bytes={} default_ttl_ms={} keys={} queues={} cache_admit={} sys_ram_pct={}",
        item.spec.ns_id.0,
        item.spec.name,
        item.used_bytes,
        item.spec.ram_limit_bytes,
        item.spec.default_ttl_ms,
        item.key_count,
        item.queue_count,
        item.cache_admit,
        item.sys_ram_pct
    );
}

fn format_slowlog_payload(payload: &[u8]) -> String {
    if let Ok(entries) = serde_json::from_slice::<Vec<SlowQueryEntry>>(payload) {
        if entries.is_empty() {
            return "(empty)".into();
        }
        let mut out = String::new();
        for (idx, e) in entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            let _ = write!(
                out,
                "id={} ts_ms={} duration_us={} ns={} core={} op=0x{:04x} key={}",
                e.id, e.ts_ms, e.duration_us, e.ns_id.0, e.core_id, e.op, e.key_preview
            );
        }
        return out;
    }
    if payload.is_empty() {
        return "(empty)".into();
    }
    String::from_utf8_lossy(payload).into_owned()
}

fn format_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
