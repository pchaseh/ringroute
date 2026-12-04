use std::{
    io, iter,
    marker::PhantomPinned,
    mem,
    net::IpAddr,
    ops::RangeInclusive,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
    pin::Pin,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use bitfield_struct::bitfield;
use io_uring::{
    IoUring, cqueue, opcode, squeue,
    types::{self, RecvMsgOut},
};
use io_uring_buf_ring::IoUringBufRing;
use log::error;
use slab::Slab;
use socket2::{Domain, SockAddr};

use crate::{
    method::{Method, ProbeId, Reply, ReplyKind, ReplyQueue},
    net::{RECVERR_CONTROL_LEN, enable_recverr, parse_ip_recverr, parse_sockaddr},
};

/// The maximum space needed for the address a reply came from, which is
/// the size of `sockaddr_in6`.
const NAME_LEN: usize = mem::size_of::<libc::sockaddr_in6>();

/// `io_recvmsg_out` (four `u32`s) plus the `NAME_LEN` bytes of name data and
/// `RECVERR_CONTROL_LEN` bytes of control data we reserve.
const RECVMSG_OVERHEAD: usize = 4 * mem::size_of::<u32>() + NAME_LEN + RECVERR_CONTROL_LEN;

/// Possible states an io_uring event can represent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum State {
    Write = 0,
    Read,
    Timeout,
}

impl State {
    const fn into_bits(self) -> u64 {
        self as _
    }

    pub(crate) const fn from_bits(value: u64) -> Self {
        match value {
            0 => Self::Write,
            1 => Self::Read,
            2 => Self::Timeout,
            _ => panic!("unexpected value"),
        }
    }
}

#[bitfield(u64)]
pub struct UserData {
    /// The slab key of a write, the index of a reader, or the index of a timeout's probe.
    pub slot: u16,
    #[bits(48)]
    pub state: State,
}

#[derive(Debug)]
enum Status {
    /// Not yet sent.
    Unsent,
    /// Scheduled to be sent.
    Sending,
    /// Successfully sent.
    InFlight { sent_at: Instant },
    /// Answered, expired, or failed to send.
    Done,
}

pub struct Probe {
    pub ttl: u8,
    status: Status,
    pub result: Option<ProbeResult>,
}

pub struct ProbeResult {
    pub source: Option<IpAddr>,
    pub rtt: Duration,
    pub kind: ReplyKind,
}

impl std::fmt::Display for ProbeResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:.3} ms", self.rtt.as_secs_f64() * 1_000.0)?;
        if let ReplyKind::Unreachable(annotation) = self.kind {
            write!(formatter, "  {annotation}")?;
        }

        Ok(())
    }
}

/// A probe's send buffers, which must outlive the send completion.
///
/// `msg` points into the other fields, so this is only ever handed out pinned.
struct Outgoing {
    packet: Vec<u8>,
    destination: SockAddr,
    iov: libc::iovec,
    control: HopLimitControl,
    msg: libc::msghdr,
    probe: ProbeId,
    _pin: PhantomPinned,
}

#[repr(C)]
struct HopLimitControl {
    header: libc::cmsghdr,
    hop_limit: libc::c_int,
}

impl HopLimitControl {
    fn new(domain: Domain, hop_limit: u8) -> Self {
        let (level, option) = if domain == Domain::IPV6 {
            (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
        } else {
            (libc::IPPROTO_IP, libc::IP_TTL)
        };

        Self {
            header: libc::cmsghdr {
                // SAFETY: `CMSG_LEN` only performs arithmetic on its argument.
                cmsg_len: unsafe { libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) } as usize,
                cmsg_level: level,
                cmsg_type: option,
            },
            hop_limit: hop_limit.into(),
        }
    }
}

impl Outgoing {
    fn new(packet: Vec<u8>, destination: SockAddr, ttl: u8, probe: ProbeId) -> Pin<Box<Self>> {
        let control = HopLimitControl::new(destination.domain(), ttl);
        let mut outgoing = Box::new(Self {
            packet,
            destination,
            iov: libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            control,
            // SAFETY: A zeroed `msghdr` is valid before its fields are populated.
            msg: unsafe { mem::zeroed() },
            probe,
            _pin: PhantomPinned,
        });

        outgoing.iov = libc::iovec {
            iov_base: outgoing.packet.as_mut_ptr().cast(),
            iov_len: outgoing.packet.len(),
        };
        outgoing.msg = libc::msghdr {
            msg_name: outgoing.destination.as_ptr().cast_mut().cast(),
            msg_namelen: outgoing.destination.len(),
            msg_iov: &raw mut outgoing.iov,
            msg_iovlen: 1,
            msg_control: (&raw mut outgoing.control).cast(),
            msg_controllen: mem::size_of::<HopLimitControl>(),
            msg_flags: 0,
        };

        Box::into_pin(outgoing)
    }
}

/// Schedule a probe to be written to `fd` and record the outgoing probe
/// details in `sending`.
fn schedule_write(
    fd: BorrowedFd<'_>,
    sending: &mut Slab<Pin<Box<Outgoing>>>,
    method: &dyn Method,
    id: ProbeId,
    probe: &mut Probe,
    timeout: &types::Timespec,
    sq: &mut squeue::SubmissionQueue,
) -> anyhow::Result<()> {
    let (packet, destination) = method.probe(id);
    let slot = sending.insert(Outgoing::new(packet, destination, probe.ttl, id));

    let sendmsg_entry = opcode::SendMsg::new(types::Fd(fd.as_raw_fd()), &sending[slot].msg)
        .build()
        .user_data(
            UserData::new()
                .with_slot(slot as u16)
                .with_state(State::Write)
                .into_bits(),
        );

    let timeout_entry = opcode::Timeout::new(timeout).build().user_data(
        UserData::new()
            .with_slot(id.0)
            .with_state(State::Timeout)
            .into_bits(),
    );

    // SAFETY: Caller must ensure that the `sending` entry will survive until
    // the corresponding write completion arrives, and `timeout` until the
    // corresponding timeout completion arrives.
    if let Err(error) = unsafe { sq.push_multiple(&[sendmsg_entry, timeout_entry]) } {
        sending.remove(slot);
        return Err(error.into());
    }

    probe.status = Status::Sending;

    Ok(())
}

/// A multishot read kept outstanding for the whole trace.
struct Multishot<'a> {
    queue: &'a ReplyQueue,
    slot: u16,
    msghdr: libc::msghdr,
}

impl<'a> Multishot<'a> {
    fn try_new(queue: &'a ReplyQueue, slot: u16) -> io::Result<Self> {
        if queue.err_queue {
            enable_recverr(&queue.socket)?;
        }

        // SAFETY: A zeroed `msghdr` is valid, and multishot recvmsg only reads
        // `msg_namelen` and `msg_controllen` from this template.
        let mut msghdr: libc::msghdr = unsafe { mem::zeroed() };
        msghdr.msg_namelen = NAME_LEN as libc::socklen_t;
        msghdr.msg_controllen = if queue.err_queue {
            RECVERR_CONTROL_LEN
        } else {
            0
        };

        Ok(Self {
            queue,
            slot,
            msghdr,
        })
    }

    /// Schedule a multishot `recvmsg` request.
    ///
    /// This request will repeatedly post a completion. Callers must check
    /// whether or not the `IORING_CQE_F_MORE` flag is set on the resulting
    /// completions and reschedule the request if not.
    fn schedule(&self, sq: &mut squeue::SubmissionQueue) -> Result<(), squeue::PushError> {
        let fd = types::Fd(self.queue.socket.as_raw_fd());
        let entry = opcode::RecvMsgMulti::new(fd, &self.msghdr, 0)
            .flags(if self.queue.err_queue {
                libc::MSG_ERRQUEUE as u32
            } else {
                0
            })
            .build()
            .user_data(
                UserData::new()
                    .with_slot(self.slot)
                    .with_state(State::Read)
                    .into_bits(),
            );

        // SAFETY: `self` is pointed at by every read it schedules, and neither
        // moves nor drops before they complete.
        unsafe { sq.push(&entry) }
    }
}

/// Given a completion representing a successful receive, process the response.
///
/// Records a [`ProbeResult`] for the probe the reply answers, unless that probe
/// already has one, and returns that probe's index.
fn handle_read(
    cqe: &cqueue::Entry,
    buf_ring: &IoUringBufRing<Vec<u8>>,
    reader: &Multishot<'_>,
    probes: &mut [Probe],
) -> Option<usize> {
    let buffer_id = cqueue::buffer_select(cqe.flags()).expect("read has a buffer ID");

    let len = cqe.result() as usize;
    // recvmsg takes up space even if we in theory read zero data.
    assert!(len > 0);

    // SAFETY: The completion names the buffer it filled and how much it wrote.
    let buffer =
        unsafe { buf_ring.get_buf(buffer_id, len) }.expect("buffer ring contains buffer ID");
    let message = RecvMsgOut::parse(&buffer, &reader.msghdr).expect("parsing msghdr");

    let (source, destination, error) = if reader.queue.err_queue {
        if message.is_control_data_truncated() {
            error!("error queue cmsg did not fit in {RECVERR_CONTROL_LEN} bytes");
            return None;
        }

        let extended = parse_ip_recverr(message.control_data())?;

        (
            parse_sockaddr(extended.source_bytes),
            parse_sockaddr(message.name_data()),
            Some(extended.error),
        )
    } else {
        (parse_sockaddr(message.name_data()), None, None)
    };
    let reply = Reply {
        source,
        destination,
        quoted: message.payload_data(),
        error,
    };

    let index = reader.queue.replies.identify(&reply)?.index();
    let probe = probes.get_mut(index)?;
    if probe.result.is_some() {
        return None;
    }
    let sent_at = match probe.status {
        Status::InFlight { sent_at } => sent_at,
        _ => return None,
    };

    probe.result = Some(ProbeResult {
        source: reply
            .source
            .as_ref()
            .map(|a| a.as_socket().expect("source is a socket address").ip()),
        rtt: sent_at.elapsed(),
        kind: reader.queue.replies.classify(&reply),
    });
    probe.status = Status::Done;
    Some(index)
}

/// Check that all io_uring features in use are supported on this system.
fn check_features_supported() -> anyhow::Result<()> {
    {
        let ring: &IoUring<squeue::Entry, cqueue::Entry> =
            &mut IoUring::builder().setup_r_disabled().build(1)?;
        let mut probe = io_uring::Probe::new();
        ring.submitter()
            .register_probe(&mut probe)
            .context("registering probe")?;

        // Multishot recvmsg was introduced in Linux 6.0
        if !probe.is_supported(opcode::RecvMsgMulti::CODE) {
            bail!("recvmsg_multishot is unsupported");
        }
    }

    Ok(())
}

struct Cursors {
    /// Oldest probe that isn't [`Status::Done`].
    head: usize,
    /// Next probe to send.
    next: usize,
    /// One past the last probe to send.
    end: usize,
}

impl Cursors {
    fn new(end: usize) -> Self {
        Self {
            head: 0,
            next: 0,
            end,
        }
    }

    /// Return true if `head` is at or ahead of `end`.
    fn exhausted(&self) -> bool {
        self.head >= self.end
    }

    /// Return true if `next` is before `end`.
    fn has_next(&self) -> bool {
        self.next < self.end
    }

    /// Return `next` and then advance it.
    fn take(&mut self) -> Option<usize> {
        if !self.has_next() {
            return None;
        }

        let popped = self.next;
        self.next += 1;
        Some(popped)
    }

    /// Advance the head to the first probe that doesn't have the status [`Status::Done`].
    fn advance_head(&mut self, probes: &[Probe]) {
        while self.head < self.next && matches!(probes[self.head].status, Status::Done) {
            self.head += 1;
        }
    }
}

pub fn run(
    method: &dyn Method,
    hops: RangeInclusive<u8>,
    timeout: Duration,
    count: u16,
    simultaneous: u16,
) -> anyhow::Result<Vec<Probe>> {
    check_features_supported()?;

    let (socket, queues) = method.open()?;
    let fd = socket.as_fd();

    let mut probes = hops
        .flat_map(|ttl| iter::repeat_n(ttl, count as usize))
        .map(|ttl| Probe {
            ttl,
            status: Status::Unsent,
            result: None,
        })
        .collect::<Vec<_>>();

    let max_in_flight = probes.len().min(simultaneous.into());
    let timeout: types::Timespec = timeout.into();

    // One send and one timeout per in-flight probe plus one read per reader.
    let ring_size = (2 * max_in_flight) + queues.len() + 1;
    let mut ring = IoUring::new(u32::try_from(ring_size)?)?;

    let buf_ring = IoUringBufRing::new_with_flags(
        &ring,
        // One buffer per in-flight probe in theory, but in reality we can require more if
        // buffers can't be recycled before getting queued.
        2 * u16::try_from(max_in_flight)?,
        0,
        RECVMSG_OVERHEAD + method.max_reply_len(),
        0,
    )?;

    let (submitter, mut sq, mut cq) = ring.split();

    // The kernel keeps a pointer into each `msghdr` for the life of its
    // multishot read, so the readers must not move again.
    let readers = queues
        .iter()
        .enumerate()
        .map(|(index, queue)| Multishot::try_new(queue, index as u16))
        .collect::<io::Result<Box<[_]>>>()?;

    for reader in &readers {
        reader.schedule(&mut sq)?;
    }

    let mut outstanding = 0;

    let mut cursors = Cursors::new(probes.len());
    let mut sending = Slab::new();

    loop {
        while outstanding < max_in_flight
            && let Some(current) = cursors.take()
        {
            schedule_write(
                fd,
                &mut sending,
                method,
                ProbeId(current as u16),
                &mut probes[current],
                &timeout,
                &mut sq,
            )?;

            sq.sync();
            outstanding += 1;
        }

        match submitter.submit_and_wait(1) {
            Ok(_) => (),
            Err(ref err) if err.raw_os_error() == Some(libc::EBUSY) => (),
            Err(err) => return Err(err.into()),
        }
        cq.sync();

        for cqe in &mut cq {
            let ret = cqe.result();
            let user_data: UserData = cqe.user_data().into();
            let state = user_data.state();

            let failed = match state {
                State::Timeout => {
                    let probe = &mut probes[usize::from(user_data.slot())];

                    if !matches!(probe.status, Status::Done) {
                        probe.status = Status::Done;
                        outstanding -= 1;
                        cursors.advance_head(&probes);
                    }

                    // A successful timeout results in `-libc::ETIME`.
                    ret != -libc::ETIME
                }
                State::Write => {
                    let outgoing = sending.remove(usize::from(user_data.slot()));
                    // The probe's timeout may have already fired.
                    if ret >= 0 && !matches!(probes[outgoing.probe.index()].status, Status::Done) {
                        probes[outgoing.probe.index()].status = Status::InFlight {
                            sent_at: Instant::now(),
                        };
                    }

                    ret < 0
                }
                State::Read => {
                    let reader = &readers[usize::from(user_data.slot())];

                    if ret >= 0
                        && let Some(index) = handle_read(&cqe, &buf_ring, reader, &mut probes)
                    {
                        outstanding -= 1;
                        cursors.advance_head(&probes);

                        if probes[index]
                            .result
                            .as_ref()
                            .is_some_and(|r| r.kind.terminates_trace())
                        {
                            // Don't simply take `index` or the other `count - 1` probes would
                            // not be sent for the last hop. Replies can arrive out of order, so
                            // keep the lowest end seen.
                            let count = usize::from(count);
                            let end = (index + 1).next_multiple_of(count);
                            cursors.end = cursors.end.min(end);
                        }
                    }

                    if !cqueue::more(cqe.flags()) {
                        reader.schedule(&mut sq)?;
                    };

                    // `-libc::EHOSTUNREACH` is expected for the error queue, but may appear on the
                    // receive queue if there are queued socket errors we have yet to read from the
                    // error queue.
                    ret < 0 && ret != -libc::EHOSTUNREACH
                }
            };

            if failed {
                let error = io::Error::from_raw_os_error(-ret);
                error!("error completing {state:?}: {error:?}");
            }

            let done = sending.is_empty() && cursors.exhausted();
            if done {
                return Ok(probes);
            }
        }

        sq.sync();
    }
}
