#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>

#define NAME "phone"
#define TTL 30
#define MCAST "224.0.0.252"
#define PORT 5355

// Get the IPv4 address of a network interface
// iface: interface name (e.g. "rndis0", "wlan0")
// ip: output buffer for the IP address string
// len: size of the ip buffer
int get_ip(const char *iface, char *ip, size_t len) {  // iface = interface name
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ip -4 addr show %s 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1", iface);
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    if (fgets(ip, len, f)) {  // ip = output buffer, len = buffer size
        char *nl = strchr(ip, '\n');  // nl = newline pointer
        if (nl) *nl = '\0';
        pclose(f);
        if (strlen(ip) > 0) return 0;
    }
    pclose(f);
    return -1;
}

// Decode a DNS-style compressed name from the packet starting at offset 'off'.
// data: raw packet bytes
// n: total packet length
// off: byte offset to start decoding from (usually 12, after the header)
// name: output buffer for the decoded hostname
// end: output pointer to the byte position after the name (for parsing following fields)
int decode_name(const unsigned char *data, int n, int off, char *name, int *end) {
    int ni = 0;  // ni = name index (current write position in name buffer)
    while (off < n && data[off] != 0) {
        int len = data[off];  // len = length of this label segment
        if (len & 0xC0) { off += 2; break; }  // 0xC0 = compression pointer (top 2 bits set), skip 2 bytes
        if (ni > 0) name[ni++] = '.';  // add dot separator between labels
        memcpy(name + ni, data + off + 1, len);  // copy label bytes (skip the length byte)
        ni += len;
        off += len + 1;  // advance past length byte + label bytes
    }
    name[ni] = '\0';  // null-terminate the decoded name
    if (off < n && data[off] == 0) off++;  // skip the terminating zero byte
    *end = off;  // end = position after the name (for caller to parse type/class fields)
    return 0;
}

// Handle an incoming LLMNR query. Build and send a response with the IP
// that received the query (determined via IP_PKTINFO).
void handle_query(int sock, struct in_addr recv_ip, unsigned char *buf, int n, struct sockaddr_in *src) {
    // sock: socket descriptor
    // recv_ip: IP address of the interface that received the query (from IP_PKTINFO)
    // buf: raw packet bytes received
    // n: number of bytes received
    // src: source address (the querier's IP and port)
    unsigned short tid, flags, qd;  // tid = transaction ID, flags = DNS flags, qd = question count
    memcpy(&tid, buf, 2);
    memcpy(&flags, buf + 2, 2);
    memcpy(&qd, buf + 4, 2);
    tid = ntohs(tid); flags = ntohs(flags); qd = ntohs(qd);

    if (flags & 0x8000) return;  // 0x8000 = QR bit (query/response). If set, it's a response, skip.

    char name[256] = {0};
    int qend = 0;  // qend = question end offset (byte position after the question name)
    decode_name(buf, n, 12, name, &qend);
    unsigned short qtype = 0;  // qtype = question type (1 = A record, 255 = ANY)
    if (qend + 2 <= n) memcpy(&qtype, buf + qend, 2);
    qtype = ntohs(qtype);

    if (strcasecmp(name, NAME) != 0) return;  // only answer queries for our NAME
    if (qtype != 1 && qtype != 255) return;    // only A and ANY queries

    char myip[16];  // myip = this interface's IP address as a string
    inet_ntop(AF_INET, &recv_ip, myip, sizeof(myip));

    int question_end = qend + 4;  // question_end = end of question section (name + type + class)

    unsigned char resp[512];  // resp = response packet buffer
    int roff = 0;  // roff = response offset (current write position in resp)

    unsigned short h[6];  // h = DNS header (6 x 16-bit fields = 12 bytes)
    h[0] = htons(tid);        // transaction ID (echoed from query)
    h[1] = htons(0x8000);     // flags: 0x8000 = QR bit set (this is a response)
    h[2] = htons(1);          // QDCOUNT = 1 question
    h[3] = htons(1);          // ANCOUNT = 1 answer
    h[4] = htons(0);          // NSCOUNT = 0 authority records
    h[5] = htons(0);          // ARCOUNT = 0 additional records
    memcpy(resp + roff, h, 12); roff += 12;

    int qsection_len = question_end - 12;  // length of question section to copy from query
    memcpy(resp + roff, buf + 12, qsection_len);  // copy question section verbatim
    roff += qsection_len;

    resp[roff++] = 0xC0; resp[roff++] = 0x0C;  // 0xC00C = DNS name compression pointer to offset 12
    resp[roff++] = 0x00; resp[roff++] = 0x01;  // type = A (IPv4 address)
    resp[roff++] = 0x00; resp[roff++] = 0x01;  // class = IN (Internet)
    resp[roff++] = (TTL >> 24) & 0xFF;         // TTL byte 0 (big-endian, 30 seconds)
    resp[roff++] = (TTL >> 16) & 0xFF;         // TTL byte 1
    resp[roff++] = (TTL >> 8) & 0xFF;          // TTL byte 2
    resp[roff++] = TTL & 0xFF;                 // TTL byte 3
    resp[roff++] = 0x00; resp[roff++] = 0x04;  // RDLENGTH = 4 bytes (IPv4 address)
    memcpy(resp + roff, &recv_ip.s_addr, 4);    // RDATA = the IP address to return
    roff += 4;

    // Send reply using sendmsg with IP_PKTINFO to set the source address.
    // sendmsg() also uses msghdr to describe the outgoing packet.
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = src;          // destination address (the querier)
    msg.msg_namelen = sizeof(*src);

    // iovec: the response buffer to send
    struct iovec iov;
    iov.iov_base = resp;
    iov.iov_len = roff;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    // Ancillary data buffer for IP_PKTINFO.
    // On send, IP_PKTINFO sets the source IP of the outgoing packet,
    // so the reply appears to come from the interface that received the query.
    char cmbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
    memset(cmbuf, 0, sizeof(cmbuf));
    msg.msg_control = cmbuf;
    msg.msg_controllen = sizeof(cmbuf);

    // cmsghdr: fill in the control message header fields
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = IPPROTO_IP;
    cmsg->cmsg_type = IP_PKTINFO;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
    // in_pktinfo: tell the kernel which source IP to use for this packet
    struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
    pi->ipi_spec_dst = recv_ip;   // source IP = receiving interface's IP
    pi->ipi_addr.s_addr = 0;      // not needed when spec_dst is set
    pi->ipi_ifindex = 0;          // let kernel pick the interface

    sendmsg(sock, &msg, 0);
    printf("answered %s -> %s (%d bytes)\n", name, myip, roff);
    fflush(stdout);
}

int main() {
    // Single socket bound to 0.0.0.0:5355
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    // Enable IP_PKTINFO: tells the kernel to include destination interface
    // info in recvmsg() ancillary data. Without this, we cannot tell which
    // interface (rndis0, wlan0, etc.) received the packet.
    int pktinfo = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_PKTINFO, &pktinfo, sizeof(pktinfo)) < 0) {
        perror("setsockopt IP_PKTINFO");
        close(sock);
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }

    // Standard approach for dynamic interface discovery:
    // "To join newly created interfaces in background, the application must
    // start a thread which rejoins on all interfaces every N seconds."
    // https://stackoverflow.com/questions/50817481/joining-to-multicast-groups-on-newly-created-interfaces-with-ip-add-membership
    // Track which interfaces we have already joined multicast on.
    // At boot, rndis0 may not exist yet, so we re-check periodically.
    struct in_addr joined[16];
    int njoined = 0;

    // Helper: join multicast on any new interfaces that have appeared.
    // Called at startup and every 5 seconds to catch rndis0 after boot.
    #define JOIN_MULTICAST() do { \
        struct ifaddrs *_ifas = NULL; \
        if (getifaddrs(&_ifas) == 0) { \
            for (struct ifaddrs *_ifa = _ifas; _ifa != NULL; _ifa = _ifa->ifa_next) { \
                if (_ifa->ifa_addr == NULL || _ifa->ifa_addr->sa_family != AF_INET) continue; \
                struct sockaddr_in *_sin = (struct sockaddr_in *)_ifa->ifa_addr; \
                if (_sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) continue; \
                int _already = 0; \
                for (int _i = 0; _i < njoined; _i++) { \
                    if (joined[_i].s_addr == _sin->sin_addr.s_addr) { _already = 1; break; } \
                } \
                if (_already) continue; \
                struct ip_mreq _mreq; \
                _mreq.imr_multiaddr.s_addr = inet_addr(MCAST); \
                _mreq.imr_interface.s_addr = _sin->sin_addr.s_addr; \
                if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &_mreq, sizeof(_mreq)) == 0) { \
                    if (njoined < 16) joined[njoined++] = _sin->sin_addr; \
                    char _ipstr[16]; \
                    inet_ntop(AF_INET, &_sin->sin_addr, _ipstr, sizeof(_ipstr)); \
                    printf("joined multicast on %s (%s)\n", _ifa->ifa_name, _ipstr); \
                    fflush(stdout); \
                } \
            } \
            freeifaddrs(_ifas); \
        } \
    } while(0)

    JOIN_MULTICAST();

    printf("listening: 0.0.0.0 on UDP/%d\n", PORT);
    fflush(stdout);

    while (1) {
        // Wait for a packet or timeout after 5 seconds.
        // On timeout, re-check for new interfaces (rndis0 may appear after boot).
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        int ready = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (ready < 0) continue;
        if (ready == 0) {
            JOIN_MULTICAST();
            continue;
        }

        unsigned char buf[512];
        struct sockaddr_in src;
        socklen_t srclen = sizeof(src);

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &src;
        msg.msg_namelen = srclen;

        struct iovec iov;
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;

        char cmbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
        memset(cmbuf, 0, sizeof(cmbuf));
        msg.msg_control = cmbuf;
        msg.msg_controllen = sizeof(cmbuf);

        int n = recvmsg(sock, &msg, 0);
        if (n <= 0) continue;

        struct in_addr recv_ip = {0};
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
             cmsg != NULL;
             cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
                if (pi->ipi_spec_dst.s_addr != 0) {
                    recv_ip = pi->ipi_spec_dst;
                } else {
                    recv_ip = pi->ipi_addr;
                }
                break;
            }
        }

        if (recv_ip.s_addr == 0) continue;
        handle_query(sock, recv_ip, buf, n, &src);
    }

    return 0;
}
