//! The privileged process: owns the database, the private key and the TUN device.

pub mod auth;
mod relay;
pub mod sessions;
pub mod signer;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use nix::sys::signal::{SigSet, Signal};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::admin::{self, Reply, Request, SessionInfo};
use crate::db::{Db, Settings, User};
use crate::ipc::{Channel, Grant, RunnerConfig, SignReply, SignRequest, ToMaster, ToRunner};
use crate::{password, sys};
use auth::Throttle;
use relay::{Relay, Sources};
use sessions::Sessions;
use signer::{Budget, Identity};

const VERIFY_THREADS: usize = 4;
const VERIFY_QUEUE: usize = 32;
const MAX_PENDING_PER_ADDRESS: u32 = 4;
const TICK: Duration = Duration::from_secs(1);

type SharedIdentity = Arc<RwLock<Arc<Identity>>>;

enum Event {
    Signal(Signal),
    /// `None` means the runner closed its channel.
    Runner(u64, Option<ToMaster>),
    Verified(Box<Verification>),
    Admin(Request, SyncSender<Reply>),
}

struct Verification {
    generation: u64,
    request: u64,
    peer: IpAddr,
    username: String,
    password: Zeroizing<String>,
    /// `None` when there is no usable account; a dummy hash is checked instead.
    user: Option<User>,
    hash: String,
    ok: bool,
}

/// Sockets and the TUN device; they outlive runner restarts.
struct Resources {
    tun: Arc<tun_rs::SyncDevice>,
    tcp: TcpListener,
    udp: Option<UdpSocket>,
}

impl Resources {
    fn open(settings: &Settings) -> Result<Resources> {
        let listen = (settings.listen_address, settings.tcp_port);
        let tcp = TcpListener::bind(listen)
            .with_context(|| format!("cannot listen on TCP {}:{}", listen.0, listen.1))?;
        let udp = (settings.udp_port != 0)
            .then(|| UdpSocket::bind((settings.listen_address, settings.udp_port)))
            .transpose()
            .context("cannot listen on UDP")?;
        let mut builder = tun_rs::DeviceBuilder::new()
            .name(settings.tun_name.as_str())
            .mtu(settings.mtu)
            .ipv4(
                settings.ipv4_gateway(),
                settings.ipv4_pool.prefix_len(),
                None,
            );
        if let (Some(address), Some(pool)) = (settings.ipv6_gateway(), settings.ipv6_pool) {
            builder = builder.ipv6(address, pool.prefix_len());
        }
        let tun = builder
            .build_sync()
            .context("cannot create the TUN device")?;
        tun.set_nonblocking(true)?;
        Ok(Resources {
            tun: Arc::new(tun),
            tcp,
            udp,
        })
    }
}

struct Runner {
    child: Child,
    control: Arc<Channel>,
    generation: u64,
    started: Instant,
    /// Stops with the runner, releasing its hold on the TUN device.
    _relay: Relay,
}

impl Runner {
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Master {
    db: Db,
    settings: Settings,
    identity: SharedIdentity,
    resources: Option<Resources>,
    runner: Option<Runner>,
    generation: u64,
    respawn_at: Instant,
    failures: u32,
    sessions: Sessions,
    /// Read by the relay; follows the connected sessions.
    sources: Sources,
    throttle: Throttle,
    pending: HashMap<IpAddr, u32>,
    events: SyncSender<Event>,
    verify: SyncSender<Box<Verification>>,
    dummy_hash: String,
    data_version: i64,
}

fn random_hex() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no randomness: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn runner_account(name: &str) -> Result<nix::unistd::User> {
    let account = nix::unistd::User::from_name(name)?.with_context(|| {
        format!(
            "user {name} does not exist; create it with `useradd --system --shell /usr/sbin/nologin {name}`"
        )
    })?;
    if account.uid.is_root() {
        bail!("run_as_user must not be a root account");
    }
    Ok(account)
}

fn runner_config(settings: &Settings, identity: &Identity) -> Box<RunnerConfig> {
    Box::new(RunnerConfig {
        certificates: identity.certificates.clone(),
        signature_schemes: identity.schemes(),
        signature_algorithm: identity.algorithm(),
        udp_port: settings.udp_port,
        mtu: settings.mtu,
        dpd_seconds: settings.dpd_seconds,
        keepalive_seconds: settings.keepalive_seconds,
        rekey_seconds: settings.rekey_seconds,
        default_domain: settings.default_domain.clone(),
        client_to_client: settings.client_to_client,
        ipv4_gateway: settings.ipv4_gateway(),
        ipv4_prefix: settings.ipv4_pool.prefix_len(),
        ipv6_gateway: settings.ipv6_gateway(),
        ipv6_prefix: settings.ipv6_pool.map_or(0, |p| p.prefix_len()),
    })
}

/// Answers signature requests from one runner until it goes away.
fn serve_signatures(channel: Channel, identity: SharedIdentity) {
    let mut budget = Budget::new();
    while let Ok(Some((request, _))) = channel.recv::<SignRequest>() {
        let signature = budget
            .take()
            .then(|| identity.read().ok().map(|i| i.clone()))
            .flatten()
            .and_then(|i| i.sign(request.scheme, &request.message));
        if signature.is_none() {
            warn!("refused a signature request");
        }
        let reply = SignReply {
            id: request.id,
            signature,
        };
        if channel.send(&reply).is_err() {
            break;
        }
    }
}

fn verify_passwords(jobs: Arc<Mutex<Receiver<Box<Verification>>>>, events: SyncSender<Event>) {
    loop {
        let job = jobs.lock().ok().and_then(|r| r.recv().ok());
        let Some(mut job) = job else { return };
        job.ok = password::verify(&job.password, &job.hash);
        if events.send(Event::Verified(job)).is_err() {
            return;
        }
    }
}

fn bind_admin(path: &Path) -> Result<UnixListener> {
    if UnixStream::connect(path).is_ok() {
        bail!("another server is already using this database");
    }
    let _ = std::fs::remove_file(path);
    // Create the socket owner-only from the start; no threads exist yet.
    let previous = nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o177));
    let listener = UnixListener::bind(path);
    nix::sys::stat::umask(previous);
    listener.with_context(|| format!("cannot create {}", path.display()))
}

fn serve_admin(listener: UnixListener, events: SyncSender<Event>) {
    let own = nix::unistd::geteuid().as_raw();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            std::thread::sleep(TICK);
            continue;
        };
        let peer =
            nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials);
        if !peer.is_ok_and(|p| p.uid() == 0 || p.uid() == own) {
            continue;
        }
        let timeout = Some(Duration::from_secs(2));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);
        let Ok(request) = admin::read_frame(&mut stream) else {
            continue;
        };
        let (sender, receiver) = sync_channel(1);
        if events.send(Event::Admin(request, sender)).is_err() {
            return;
        }
        if let Ok(reply) = receiver.recv() {
            let _ = admin::write_frame(&mut stream, &reply);
        }
    }
}

impl Master {
    fn timeout(&self) -> Duration {
        Duration::from_secs(self.settings.cookie_timeout_seconds.into())
    }

    fn start_runner(&mut self) -> Result<()> {
        let resources = self.resources.as_ref().context("no network resources")?;
        let account = runner_account(&self.settings.run_as_user)?;
        let (control, control_child) = sys::seqpacket_pair()?;
        let (sign, sign_child) = sys::seqpacket_pair()?;
        let mut command = Command::new("/proc/self/exe");
        command
            .arg("runner")
            .args(["--uid", &account.uid.to_string()])
            .args(["--gid", &account.gid.to_string()])
            .env_clear()
            .envs(std::env::var_os("RUST_LOG").map(|v| ("RUST_LOG", v)));
        let child = sys::spawn_with_channels(command, &control_child, &sign_child)?;
        drop((control_child, sign_child));

        nix::sys::socket::setsockopt(
            &control,
            nix::sys::socket::sockopt::SendTimeout,
            &nix::sys::time::TimeVal::new(5, 0),
        )?;
        self.generation += 1;
        let generation = self.generation;
        let control = Arc::new(Channel::new(control));
        let identity = self.identity.clone();
        let sign = Channel::new(sign);
        std::thread::spawn(move || serve_signatures(sign, identity));
        let (reader, events) = (control.clone(), self.events.clone());
        std::thread::spawn(move || {
            loop {
                let message = reader.recv::<ToMaster>().ok().flatten().map(|(m, _)| m);
                let closed = message.is_none();
                if events.send(Event::Runner(generation, message)).is_err() || closed {
                    break;
                }
            }
        });

        let identity = self
            .identity
            .read()
            .map_err(|_| anyhow!("poisoned"))?
            .clone();
        let (relay, packets) = Relay::start(resources.tun.clone(), self.sources.clone())?;
        let mut fds = vec![packets.as_raw_fd(), resources.tcp.as_raw_fd()];
        fds.extend(resources.udp.as_ref().map(|u| u.as_raw_fd()));
        let runner = Runner {
            child,
            control,
            generation,
            started: Instant::now(),
            _relay: relay,
        };
        let init = ToRunner::Init(runner_config(&self.settings, &identity));
        if let Err(error) = runner.control.send_fds(&init, &fds) {
            runner.stop();
            return Err(error.context("cannot initialise the runner"));
        }
        info!(pid = runner.child.id(), "runner started");
        self.runner = Some(runner);
        Ok(())
    }

    /// Cleans up after a runner that exited and schedules the next one.
    fn runner_gone(&mut self) {
        let Some(mut runner) = self.runner.take() else {
            return;
        };
        let _ = runner.child.kill();
        let status = runner.child.wait().ok();
        warn!(?status, "runner exited, restarting");
        if runner.started.elapsed() > Duration::from_secs(60) {
            self.failures = 0;
        }
        self.failures = (self.failures + 1).min(6);
        self.respawn_at = Instant::now() + Duration::from_millis(250 << self.failures);
        self.sessions.disconnect_all(self.timeout(), Instant::now());
        self.pending.clear();
    }

    fn send(&mut self, message: &ToRunner) {
        if let Some(runner) = &self.runner
            && let Err(error) = runner.control.send(message)
        {
            warn!(%error, "cannot reach the runner");
            self.runner_gone();
        }
    }

    fn kick(&mut self, session: u64) -> bool {
        let existed = self.sessions.remove(session);
        self.send(&ToRunner::Kick { session });
        existed
    }

    fn handle_runner(&mut self, message: ToMaster) -> Result<()> {
        match message {
            ToMaster::Auth {
                request,
                username,
                password,
                peer,
            } => self.authenticate(request, username, Zeroizing::new(password), peer)?,
            ToMaster::Connect {
                request,
                cookie,
                peer,
            } => {
                let grant = self.connect(&cookie, peer)?;
                self.send(&ToRunner::Connect { request, grant });
            }
            ToMaster::Disconnected {
                session,
                tunnel,
                logout,
            } => {
                self.sessions
                    .disconnected(session, tunnel, logout, self.timeout(), Instant::now());
                info!(session, logout, "tunnel closed");
            }
        }
        Ok(())
    }

    fn authenticate(
        &mut self,
        request: u64,
        username: String,
        password: Zeroizing<String>,
        peer: IpAddr,
    ) -> Result<()> {
        let reject = ToRunner::Auth {
            request,
            cookie: None,
        };
        if username.len() > crate::ipc::MAX_USERNAME || password.len() > crate::ipc::MAX_PASSWORD {
            self.send(&reject);
            return Ok(());
        }
        let limit = self.settings.max_auth_failures;
        let waiting = self.pending.get(&peer).copied().unwrap_or(0);
        if waiting >= MAX_PENDING_PER_ADDRESS
            || !self
                .throttle
                .allowed(peer, &username, limit, Instant::now())
        {
            warn!(%peer, user = ?username, "login throttled");
            self.send(&reject);
            return Ok(());
        }
        let user = self.db.user(&username)?.filter(|u| u.enabled);
        let hash = user
            .as_ref()
            .map_or_else(|| self.dummy_hash.clone(), |u| u.password_hash.clone());
        let job = Box::new(Verification {
            generation: self.generation,
            request,
            peer,
            username,
            password,
            user,
            hash,
            ok: false,
        });
        if self.verify.try_send(job).is_ok() {
            *self.pending.entry(peer).or_default() += 1;
        } else {
            self.send(&reject);
        }
        Ok(())
    }

    fn verified(&mut self, job: Verification) -> Result<()> {
        if job.generation != self.generation {
            return Ok(());
        }
        if let Some(count) = self.pending.get_mut(&job.peer) {
            *count -= 1;
            if *count == 0 {
                self.pending.remove(&job.peer);
            }
        }
        let cookie = match job.user.filter(|_| job.ok) {
            Some(user) => {
                let cookie = random_hex()?;
                info!(user = %user.username, peer = %job.peer, "login accepted");
                let now = Instant::now();
                self.sessions
                    .create(user, cookie.clone(), job.peer, self.timeout(), now);
                Some(cookie)
            }
            None => {
                warn!(user = ?job.username, peer = %job.peer, "login failed");
                self.throttle
                    .record_failure(job.peer, &job.username, Instant::now());
                None
            }
        };
        self.send(&ToRunner::Auth {
            request: job.request,
            cookie,
        });
        Ok(())
    }

    fn connect(&mut self, cookie: &str, peer: IpAddr) -> Result<Option<Box<Grant>>> {
        let reserved: HashSet<_> = self
            .db
            .users()?
            .iter()
            .filter_map(|u| u.static_ipv4)
            .collect();
        let assignment = match self
            .sessions
            .connect(cookie, peer, &self.settings, &reserved)
        {
            Ok(assignment) => assignment,
            Err(refused) => {
                warn!(%peer, ?refused, "tunnel refused");
                return Ok(None);
            }
        };
        for old in assignment.evicted {
            self.send(&ToRunner::Kick { session: old });
        }
        let Some(session) = self.sessions.iter().find(|s| s.id == assignment.session) else {
            return Ok(None);
        };
        let username = session.user.username.clone();
        let profile = self.db.network_profile(session.user.group_id)?;
        info!(user = %username, %peer, address = %assignment.ipv4, "tunnel granted");
        // Before the grant, so that the first packets are not dropped.
        self.sync_sources();
        Ok(Some(Box::new(Grant {
            session: assignment.session,
            tunnel: assignment.tunnel,
            ipv4: assignment.ipv4,
            ipv6: assignment.ipv6,
            include: profile.include.iter().map(ToString::to_string).collect(),
            exclude: profile.exclude.iter().map(ToString::to_string).collect(),
            dns: profile.dns,
            split_dns: profile.split_dns,
        })))
    }

    fn sync_sources(&self) {
        let connected = self
            .sessions
            .iter()
            .filter(|s| s.connected)
            .filter_map(|s| s.ipv4)
            .flat_map(|ipv4| {
                let ipv6 = sessions::mirror(&self.settings, ipv4).map(IpAddr::from);
                std::iter::once(IpAddr::from(ipv4)).chain(ipv6)
            })
            .collect();
        *self
            .sources
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = connected;
    }

    fn handle_admin(&mut self, request: Request) -> Result<Reply> {
        Ok(match request {
            Request::Kick { session } => {
                info!(session, "kicked by administrator");
                Reply::Kicked(self.kick(session))
            }
            Request::List => {
                let groups: HashMap<i64, String> = self
                    .db
                    .groups()?
                    .into_iter()
                    .map(|g| (g.id, g.name))
                    .collect();
                let mut list: Vec<SessionInfo> = self
                    .sessions
                    .iter()
                    .filter_map(|s| {
                        Some(SessionInfo {
                            id: s.id,
                            username: s.user.username.clone(),
                            group: s
                                .user
                                .group_id
                                .and_then(|id| groups.get(&id).cloned())
                                .unwrap_or_default(),
                            address: s.ipv4?.to_string(),
                            peer: s.peer.to_string(),
                            connected: s.connected,
                            age_seconds: s.created.elapsed().as_secs(),
                        })
                    })
                    .collect();
                list.sort_by_key(|s| s.id);
                Reply::Sessions(list)
            }
        })
    }

    /// Applies database changes. `tls` forces the certificate and key to be re-read.
    fn reload(&mut self, tls: bool) -> Result<()> {
        let mut settings = self.db.settings()?;
        // An unusable account must neither cost us the runner nor hold back other changes.
        if let Err(error) = runner_account(&settings.run_as_user) {
            warn!("run_as_user not applied: {error:#}");
            settings.run_as_user.clone_from(&self.settings.run_as_user);
        }
        let paths_changed = settings.certificate_path != self.settings.certificate_path
            || settings.private_key_path != self.settings.private_key_path;
        if tls || paths_changed {
            let identity = Identity::load(&settings.certificate_path, &settings.private_key_path)?;
            *self.identity.write().map_err(|_| anyhow!("poisoned"))? = Arc::new(identity);
        }
        if settings.resources_differ(&self.settings) {
            info!("network settings changed, restarting");
            if let Some(runner) = self.runner.take() {
                runner.stop();
            }
            self.sessions.clear();
            self.pending.clear();
            self.resources = None;
            match Resources::open(&settings) {
                Ok(resources) => self.resources = Some(resources),
                Err(error) => {
                    self.resources = Some(
                        Resources::open(&self.settings).context("cannot restore the old setup")?,
                    );
                    self.start_runner()?;
                    return Err(error);
                }
            }
            self.settings = settings;
            return self.start_runner();
        }
        self.settings = settings;

        // Drop sessions whose account no longer allows them.
        let users: HashMap<i64, User> = self.db.users()?.into_iter().map(|u| (u.id, u)).collect();
        let stale: Vec<u64> = self
            .sessions
            .iter()
            .filter(|s| {
                !users
                    .get(&s.user.id)
                    .is_some_and(|u| u.enabled && *u == s.user)
            })
            .map(|s| s.id)
            .collect();
        for session in stale {
            info!(session, "account changed, disconnecting");
            self.kick(session);
        }

        let identity = self
            .identity
            .read()
            .map_err(|_| anyhow!("poisoned"))?
            .clone();
        self.send(&ToRunner::Update(runner_config(&self.settings, &identity)));
        Ok(())
    }

    fn tick(&mut self) {
        let now = Instant::now();
        self.sessions.expire(now);
        self.throttle.prune(now);
        match self.db.data_version() {
            Ok(version) if version != self.data_version => {
                self.data_version = version;
                if let Err(error) = self.reload(false) {
                    warn!("new configuration not applied: {error:#}");
                }
            }
            Ok(_) => {}
            Err(error) => warn!(%error, "cannot read the database"),
        }
        let exited = self
            .runner
            .as_mut()
            .is_some_and(|r| !matches!(r.child.try_wait(), Ok(None)));
        if exited {
            self.runner_gone();
        }
        if self.runner.is_none()
            && now >= self.respawn_at
            && let Err(error) = self.start_runner()
        {
            warn!("cannot restart the runner: {error:#}");
            self.respawn_at = now + Duration::from_secs(10);
        }
    }

    fn run(&mut self, events: Receiver<Event>) -> Result<()> {
        let mut next_tick = Instant::now() + TICK;
        loop {
            let wait = next_tick.saturating_duration_since(Instant::now());
            let result = match events.recv_timeout(wait) {
                Ok(Event::Signal(Signal::SIGHUP)) => {
                    info!("reloading");
                    self.reload(true)
                }
                Ok(Event::Signal(signal)) => {
                    info!(%signal, "shutting down");
                    return Ok(());
                }
                Ok(Event::Runner(generation, message)) => {
                    if self.runner.as_ref().map(|r| r.generation) != Some(generation) {
                        Ok(())
                    } else if let Some(message) = message {
                        self.handle_runner(message)
                    } else {
                        self.runner_gone();
                        Ok(())
                    }
                }
                Ok(Event::Verified(job)) => self.verified(*job),
                Ok(Event::Admin(request, reply)) => self.handle_admin(request).map(|r| {
                    let _ = reply.send(r);
                }),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(()),
                Err(error) => return Err(error.into()),
            };
            if let Err(error) = result {
                warn!("{error:#}");
            }
            if Instant::now() >= next_tick {
                self.tick();
                next_tick = Instant::now() + TICK;
            }
            // Covers every way a session can end.
            self.sync_sources();
        }
    }
}

pub fn run(db_path: &Path) -> Result<()> {
    if !nix::unistd::geteuid().is_root() {
        bail!("`serve` needs root to create the TUN device");
    }
    if !db_path.exists() {
        bail!(
            "{} does not exist; create it with `ocserv-tiny tui`",
            db_path.display()
        );
    }
    // Block before any thread exists so that only the signal thread sees these.
    let mut signals = SigSet::empty();
    for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGTERM] {
        signals.add(signal);
    }
    signals.thread_block()?;

    let db = Db::open(db_path)?;
    let data_version = db.data_version()?;
    let settings = db.settings()?;
    let identity = Identity::load(&settings.certificate_path, &settings.private_key_path)?;
    let resources = Resources::open(&settings)?;
    let admin_path: PathBuf = admin::socket_path(db_path);
    let listener = bind_admin(&admin_path)?;

    let (events, receiver) = sync_channel(256);
    let (verify, jobs) = sync_channel(VERIFY_QUEUE);
    let jobs = Arc::new(Mutex::new(jobs));
    for _ in 0..VERIFY_THREADS {
        let (jobs, events) = (jobs.clone(), events.clone());
        std::thread::spawn(move || verify_passwords(jobs, events));
    }
    let signal_events = events.clone();
    std::thread::spawn(move || {
        while let Ok(signal) = signals.wait() {
            if signal_events.send(Event::Signal(signal)).is_err() {
                break;
            }
        }
    });
    let admin_events = events.clone();
    std::thread::spawn(move || serve_admin(listener, admin_events));

    let mut master = Master {
        db,
        settings,
        identity: Arc::new(RwLock::new(Arc::new(identity))),
        resources: Some(resources),
        runner: None,
        generation: 0,
        respawn_at: Instant::now(),
        failures: 0,
        sessions: Sessions::default(),
        sources: Sources::default(),
        throttle: Throttle::default(),
        pending: HashMap::new(),
        events,
        verify,
        dummy_hash: password::hash(&random_hex()?)?,
        data_version,
    };
    let result = master.start_runner().and_then(|()| master.run(receiver));
    if let Some(runner) = master.runner.take() {
        runner.stop();
    }
    let _ = std::fs::remove_file(admin_path);
    result
}
