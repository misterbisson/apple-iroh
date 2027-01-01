/* apple-iroh — iroh as a static library for Apple platforms.
 *
 * Every function returns int32_t. Zero or positive is success; negative is one
 * of the APPLE_IROH_ERR_* values. Nothing panics across this boundary: the Rust
 * side is built with panic = "abort", so failures come back as codes.
 *
 * Endpoint ids cross as 64 lowercase hex characters. String-out functions write
 * UTF-8 with NO trailing NUL, return the number of bytes written, and return
 * APPLE_IROH_ERR_BUFFER rather than truncating.
 */
#ifndef APPLE_IROH_H
#define APPLE_IROH_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APPLE_IROH_ERR_NOT_STARTED     (-1)
#define APPLE_IROH_ERR_ALREADY_STARTED (-2)
#define APPLE_IROH_ERR_BIND            (-3)
#define APPLE_IROH_ERR_BAD_ID          (-4)
#define APPLE_IROH_ERR_CONNECT         (-5)
#define APPLE_IROH_ERR_BUFFER          (-6)
#define APPLE_IROH_ERR_NO_REMOTE       (-7)
#define APPLE_IROH_ERR_BAD_KEY         (-8)
#define APPLE_IROH_ERR_CLOSED          (-9)
#define APPLE_IROH_ERR_STREAM          (-10)
#define APPLE_IROH_ERR_PORT            (-11) /* bad port, or loopback bind failed */
#define APPLE_IROH_ERR_PATH            (-12) /* socket path not UTF-8, or too long */
#define APPLE_IROH_ERR_RELAY           (-13) /* a relay list, or a relay, that can't be used */

/* A secret key is exactly this many bytes. */
#define APPLE_IROH_SECRET_KEY_LEN      (32)

/* Path flags. A bitmask, not an enum: both can be true at once, and that state
 * is a relay connection in the middle of upgrading to a direct one. */
#define APPLE_IROH_PATH_RELAY  (1)
#define APPLE_IROH_PATH_DIRECT (2)

/* One relay. url is https://, or http:// to this machine's own loopback address
 * (there is no TLS on that one, so a token would be readable anywhere else).
 * token is sent to the relay as Authorization: Bearer, or is NULL. quic_port is
 * the UDP port the relay tells an endpoint its public address on, 0 for iroh's
 * default of 7842. The strings are copied. (v0.12.0) */
typedef struct {
    const char *url;
    const char *token;
    int32_t quic_port;
} apple_iroh_relay_entry;

/* Binds an endpoint with THESE relays and no lookup service, and starts
 * accepting — from ids on the allow list only. Accepting matters even on a side
 * that only dials, because hole punching is two-sided. (v0.12.0)
 *
 * key is a 32-byte secret key the caller kept, or NULL with a length of 0 for a
 * new one. The id is the public half of the key, so a new key is a new id.
 *
 * There is no other way to start, and no default list. Up to v0.11.0 this took
 * no relays and used n0's public ones, with n0's lookup. Now an empty list, or
 * one with a wrong entry anywhere in it, is APPLE_IROH_ERR_RELAY and nothing
 * starts. */
int32_t apple_iroh_start(const uint8_t *key, int32_t key_len,
                         const apple_iroh_relay_entry *relays, int32_t relay_count);

/* Gives a running endpoint one more relay. APPLE_IROH_ERR_RELAY for an address
 * already listed, even with another token: iroh goes on showing a relay the
 * token it first used. To give a new token, spell the address another way
 * (https://relay/?2), add that, then remove the old spelling. (v0.12.0) */
int32_t apple_iroh_add_relay(const apple_iroh_relay_entry *relay);

/* Takes one relay away from a running endpoint. iroh stays with a relay that
 * refuses it, so leaving one is the caller's to decide. APPLE_IROH_ERR_RELAY for
 * one that isn't listed, and for the last one. (v0.12.0) */
int32_t apple_iroh_remove_relay(const char *url);

/* The relay this endpoint can be found at, and what came of the last try at it,
 * in state (nullable). Returns the bytes written, or 0 when none is picked yet.
 * Refused and failed are kept while iroh tries again. (v0.12.0) */
#define APPLE_IROH_HOME_CONNECTING (0) /* no try has ended yet, or it was lost */
#define APPLE_IROH_HOME_CONNECTED  (1)
#define APPLE_IROH_HOME_REFUSED    (2) /* the relay answered, and said no */
#define APPLE_IROH_HOME_FAILED     (3) /* the relay didn't answer, or the connection broke */
int32_t apple_iroh_home(char *buf, int32_t cap, int32_t *state);

/* Writes the running endpoint's 32-byte secret key, and returns 32. Whoever
 * holds these bytes can answer as this endpoint: keep them where only this
 * device can read them. */
int32_t apple_iroh_secret_key(uint8_t *buf, int32_t cap);

/* Writes this endpoint's id, 64 hex characters. */
int32_t apple_iroh_endpoint_id(char *buf, int32_t cap);

/* Dials a remote through every relay listed, and holds the connection open.
 * There is no lookup, so both sides have to list a relay the other uses. BLOCKS — call it off the main
 * thread. A dial that reaches a relay, exchanges addresses and attempts a hole
 * punch is not fast, and on a bad network it is slow. */
int32_t apple_iroh_connect(const char *id_hex);

/* Ends the held connection to one remote, so the next dial starts clean. A
 * connection through a relay that has gone is silent for 35 seconds before it
 * ends, and dialling beside it finds the same dead path. What it carried fails,
 * a forward keeps its port, and apple_iroh_path returns APPLE_IROH_ERR_CLOSED
 * until something dials again. (v0.12.0) */
int32_t apple_iroh_close(const char *id_hex);

/* How many packets have arrived on the held connection. iroh sends one every 5
 * seconds with nothing to carry, so this moves on a slow connection and an idle
 * one, and stops on a dead one. A new connection starts from 0.
 * APPLE_IROH_ERR_CLOSED once it has closed. (v0.12.0) */
int32_t apple_iroh_packets(const char *id_hex, uint64_t *received);

/* How the connection is currently carried: APPLE_IROH_PATH_RELAY |
 * APPLE_IROH_PATH_DIRECT. Zero means the remote is known with no address in
 * active use; APPLE_IROH_ERR_NO_REMOTE means it has never been heard of, which
 * is a different thing while a dial is in flight. APPLE_IROH_ERR_CLOSED means
 * the held connection has closed — including refused by the other side's allow
 * list, which a successful connect does not rule out. */
int32_t apple_iroh_path(const char *id_hex);

/* Which path the held connection is SENDING on: APPLE_IROH_PATH_RELAY or
 * APPLE_IROH_PATH_DIRECT, or 0 when none is selected. apple_iroh_path reports
 * open addresses, and relay and direct are usually both open; this is where the
 * bytes go. rtt_us (nullable) gets that path's round-trip estimate in
 * microseconds. APPLE_IROH_ERR_NO_REMOTE when no connection is held. (v0.5.0) */
int32_t apple_iroh_selected(const char *id_hex, int32_t *rtt_us);

/* What KIND of address the selected path uses, at each end: remote_kind for
 * where bytes are sent, local_kind for this device's address on that path
 * (either nullable). A kind, never the address. Returns what apple_iroh_selected
 * returns; with nothing selected both kinds are APPLE_IROH_ADDR_UNKNOWN. (v0.8.0) */
#define APPLE_IROH_ADDR_UNKNOWN    (0)
#define APPLE_IROH_ADDR_RELAY      (1)
#define APPLE_IROH_ADDR_LOOPBACK   (2)
#define APPLE_IROH_ADDR_PRIVATE    (3)  /* RFC 1918, or IPv6 fc00::/7 */
#define APPLE_IROH_ADDR_LINK_LOCAL (4)  /* 169.254/16, or fe80::/10 */
#define APPLE_IROH_ADDR_SHARED     (5)  /* 100.64/10: CGNAT, and Tailscale's range */
#define APPLE_IROH_ADDR_PUBLIC     (6)
#define APPLE_IROH_ADDR_V6         (16) /* added to a kind for an IPv6 address */
int32_t apple_iroh_selected_addr(const char *id_hex, int32_t *remote_kind, int32_t *local_kind);

/* The relay carrying this remote, or zero bytes written when none is active. */
int32_t apple_iroh_relay(const char *id_hex, char *buf, int32_t cap);

/* Who may connect in. The list starts EMPTY, and empty means nobody: an
 * endpoint that was never told whom to accept refuses everyone. Dials out are
 * not checked against it — a dial names its remote and the handshake proves
 * the remote is that one. */
int32_t apple_iroh_allow(const char *id_hex);
void apple_iroh_allow_none(void);

/* Incoming connections refused because their id was not allowed. Tells "nobody
 * arrived" apart from "somebody arrived and was turned away". */
int32_t apple_iroh_refused(void);

/* Times bytes arriving from a held connection's remote for duration_ms, and
 * writes how many arrived in each interval_ms into samples, which needs room
 * for ceil(duration_ms / interval_ms). Returns the intervals covered: fewer
 * than that means the stream ended early, and the rest were NOT measured.
 * first_byte_ms (nullable) gets ms from asking to the first byte, or -1.
 *
 * The remote answers with zeros until the reader stops, so the reading is the
 * path and not a disk. Both ends answer pulls. BLOCKS for the duration — sample
 * apple_iroh_path from another thread meanwhile, because a figure without the
 * path that carried it means nothing. Needs v0.4.0 at both ends; the protocol
 * name changed so an older endpoint fails to connect rather than never answer. */
int32_t apple_iroh_pull(const char *id_hex, int32_t duration_ms, int32_t interval_ms,
                        uint64_t *samples, int32_t cap, int32_t *first_byte_ms);

/* What iroh last learned about this endpoint's network, as APPLE_IROH_NET_FIELDS
 * int32 slots at the indices below. Tri-states are -1 unknown, 0 no, 1 yes.
 * Returns APPLE_IROH_NET_FIELDS when a report exists, 0 before iroh's first
 * report, APPLE_IROH_ERR_BUFFER when cap is short. No address crosses: only
 * whether one was seen. iroh re-runs the report when the network changes, so
 * poll it to see the network move. (v0.6.0) */
#define APPLE_IROH_NET_UDP_V4     (0)
#define APPLE_IROH_NET_UDP_V6     (1)
#define APPLE_IROH_NET_VARIES_V4  (2) /* public address differs by server asked */
#define APPLE_IROH_NET_VARIES_V6  (3)
#define APPLE_IROH_NET_PUBLIC_V4  (4) /* a public address was seen */
#define APPLE_IROH_NET_PUBLIC_V6  (5)
#define APPLE_IROH_NET_CAPTIVE    (6)
#define APPLE_IROH_NET_RELAY_US   (7) /* round trip to preferred relay, -1 none */
#define APPLE_IROH_NET_FIELDS     (8)
int32_t apple_iroh_net_report(int32_t *fields, int32_t cap);

/* Pipes a loopback port on this side to the remote's exposed port, and writes
 * the port into port_out. Binds 127.0.0.1 only, on a port the system picks, and
 * carries each TCP connection made to it over its own stream on the held
 * connection, looked up at each accept so a redial needs no new port. Asking
 * again for the same remote returns the same port. Bytes, not requests: whatever
 * speaks to the port speaks to what the other side exposed. APPLE_IROH_ERR_NO_REMOTE
 * when no connection is held. (v0.7.0) */
int32_t apple_iroh_forward(const char *id_hex, int32_t *port_out);

/* Lets held connections reach ONE loopback port on this side through their
 * apple_iroh_forward: 127.0.0.1 on this port, never a host or port the remote
 * names. Zero, where it starts and where apple_iroh_stop puts it, exposes
 * nothing, and a forwarded stream is then refused and counted. (v0.7.0) */
int32_t apple_iroh_expose(int32_t port);

/* Lets held connections reach ONE Unix socket on this side instead of a port,
 * through their apple_iroh_forward. NULL or "" exposes nothing. Any process on
 * the device can connect to a loopback port; a socket in the app's own
 * container is out of other apps' reach, so the server behind it hears only
 * from this side, which matters where it can't see who connected, as on iOS.
 * A stream that finds nothing listening is refused and counted, as with a
 * port. Setting either this or apple_iroh_expose clears the other, and
 * apple_iroh_stop clears both. APPLE_IROH_ERR_PATH for a path that isn't UTF-8
 * or is over 103 bytes. (v0.10.0) */
int32_t apple_iroh_expose_unix(const char *path);

/* What forwarding has carried since the endpoint started, as APPLE_IROH_CARRIED_FIELDS
 * uint64 slots at the indices below; returns APPLE_IROH_CARRIED_FIELDS. SENT is
 * from the local socket to the remote, RECEIVED the other way. An instrument has
 * to show it was in the path: a player fed from somewhere else looks the same
 * as one fed over iroh. (v0.7.0) */
#define APPLE_IROH_CARRIED_FORWARD_STREAMS  (0)
#define APPLE_IROH_CARRIED_FORWARD_FAILED   (1)
#define APPLE_IROH_CARRIED_FORWARD_SENT     (2)
#define APPLE_IROH_CARRIED_FORWARD_RECEIVED (3)
#define APPLE_IROH_CARRIED_EXPOSE_STREAMS   (4)
#define APPLE_IROH_CARRIED_EXPOSE_FAILED    (5)
#define APPLE_IROH_CARRIED_EXPOSE_SENT      (6)
#define APPLE_IROH_CARRIED_EXPOSE_RECEIVED  (7)
#define APPLE_IROH_CARRIED_FIELDS           (8)
int32_t apple_iroh_carried(uint64_t *fields, int32_t cap);

/* Bytes sent and received through a relay, and directly, as
 * APPLE_IROH_MOVED_FIELDS uint64 slots at the indices below; returns
 * APPLE_IROH_MOVED_FIELDS. (v0.11.0)
 *
 * Counted by the QUIC datagram, over every connection, so it is more than
 * apple_iroh_carried counts for the same streams. Only the datagram is counted.
 * On a direct path that leaves out UDP and IP headers. On a relayed one it
 * leaves out the relay protocol's own frame (over 32 bytes each time), the
 * relay's pings, and WebSocket, TLS and TCP.
 *
 * Relay sent is counted when it is handed to the relay connection, so it can
 * read slightly high if that connection breaks before the write finishes.
 *
 * Direct is everything on the endpoint's own UDP sockets, so it also holds
 * iroh's checks of the network and its tries for a direct path. It is usually
 * not zero where every connection was relayed, and it usually grows with
 * nothing connected. On a network that drops UDP nothing arrives directly, and
 * received stays at zero. The port mapper has sockets of its own, which aren't
 * counted.
 *
 * Since the library loaded, across every endpoint it has run: unlike
 * apple_iroh_carried, stopping and starting doesn't reset it. Never blocks, and
 * works with no endpoint running. */
#define APPLE_IROH_MOVED_RELAY_SENT      (0)
#define APPLE_IROH_MOVED_RELAY_RECEIVED  (1)
#define APPLE_IROH_MOVED_DIRECT_SENT     (2)
#define APPLE_IROH_MOVED_DIRECT_RECEIVED (3)
#define APPLE_IROH_MOVED_FIELDS          (4)
int32_t apple_iroh_moved(uint64_t *fields, int32_t cap);

/* Drops every held connection, every forward, the exposed port or socket and
 * the endpoint. */
void apple_iroh_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* APPLE_IROH_H */
