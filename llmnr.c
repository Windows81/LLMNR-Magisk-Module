#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/ip.h>

#define NAME "phone"
#define TTL 30
#define MCAST "224.0.0.252"
#define PORT 5355

// Get the IPv4 address of a network interface
int get_ip(const char *iface, char *ip, size_t len) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ip -4 addr show %s 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1", iface);
    FILE *f = popen(cmd, "r");
    if (!f) return -1;
    if (fgets(ip, len, f)) {
        char *nl = strchr(ip, '\n');
        if (nl) *nl = '\0';
        pclose(f);
        if (strlen(ip) > 0) return 0;
    }
    pclose(f);
    return -1;
}

// Decode a DNS-style compressed name from the packet starting at offset 'off'.
int decode_name(const unsigned char *data, int n, int off, char *name, int *end) {
    int ni = 0;
    while (off < n && data[off] != 0) {
        int len = data[off];
        if (len & 0xC0) { off += 2; break; }
        if (ni > 0) name[ni++] = '.';
        memcpy(name + ni, data + off + 1, len);
        ni += len;
        off += len + 1;
    }
    name[ni] = '\0';
    if (off < n && data[off] == 0) off++;
    *end = off;
    return 0;
}

// Handle an incoming LLMNR query. Build and send a response with the IP
// that received the query (determined via IP_PKTINFO).
void handle_query(int sock, struct in_addr recv_ip, unsigned char *buf, int n, struct sockaddr_in *src) {
    unsigned short tid, flags, qd;
    memcpy(&tid, buf, 2);
    memcpy(&flags, buf + 2, 2);
    memcpy(&qd, buf + 4, 2);
    tid = ntohs(tid); flags = ntohs(flags); qd = ntohs(qd);

    if (flags & 0x8000) return;

    char name[256] = {0};
    int qend = 0;
    decode_name(buf, n, 12, name, &qend);
    unsigned short qtype = 0;
    if (qend + 2 <= n) memcpy(&qtype, buf + qend, 2);
    qtype = ntohs(qtype);

    if (strcasecmp(name, NAME) != 0) return;
    if (qtype != 1 && qtype != 255) return;

    char myip[16];
    inet_ntop(AF_INET, &recv_ip, myip, sizeof(myip));

    int question_end = qend + 4;

    unsigned char resp[512];
    int roff = 0;

    unsigned short h[6];
    h[0] = htons(tid);
    h[1] = htons(0x8000);
    h[2] = htons(1);
    h[3] = htons(1);
    h[4] = htons(0);
    h[5] = htons(0);
    memcpy(resp + roff, h, 12); roff += 12;

    int qsection_len = question_end - 12;
    memcpy(resp + roff, buf + 12, qsection_len);
    roff += qsection_len;

    resp[roff++] = 0xC0;
    resp[roff++] = 0x0C;
    resp[roff++] = 0x00; resp[roff++] = 0x01;
    resp[roff++] = 0x00; resp[roff++] = 0x01;
    resp[roff++] = (TTL >> 24) & 0xFF;
    resp[roff++] = (TTL >> 16) & 0xFF;
    resp[roff++] = (TTL >> 8) & 0xFF;
    resp[roff++] = TTL & 0xFF;
    resp[roff++] = 0x00; resp[roff++] = 0x04;
    memcpy(resp + roff, &recv_ip.s_addr, 4);
    roff += 4;

    // Send reply using sendmsg with IP_PKTINFO to set the source address
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = src;
    msg.msg_namelen = sizeof(*src);

    struct iovec iov;
    iov.iov_base = resp;
    iov.iov_len = roff;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    // Build ancillary data with IP_PKTINFO to set source address
    char cmbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
    memset(cmbuf, 0, sizeof(cmbuf));
    msg.msg_control = cmbuf;
    msg.msg_controllen = sizeof(cmbuf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = IPPROTO_IP;
    cmsg->cmsg_type = IP_PKTINFO;
    cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
    struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
    pi->ipi_spec_dst = recv_ip;
    pi->ipi_addr.s_addr = 0;
    pi->ipi_ifindex = 0;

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

    // Enable IP_PKTINFO so recvmsg() tells us which interface received the packet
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

    // Join the LLMNR multicast group on all interfaces
    // We join on INADDR_ANY to receive on every interface
    struct ip_mreq mreq;
    mreq.imr_multiaddr.s_addr = inet_addr(MCAST);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        perror("setsockopt IP_ADD_MEMBERSHIP");
        close(sock);
        return 1;
    }

    printf("listening: 0.0.0.0 on UDP/%d\n", PORT);
    fflush(stdout);

    while (1) {
        unsigned char buf[512];
        struct sockaddr_in src;
        socklen_t srclen = sizeof(src);

        // Use recvmsg to get the destination IP via IP_PKTINFO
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

        if (recv_ip.s_addr == 0) continue; // no destination info
        handle_query(sock, recv_ip, buf, n, &src);
    }
    return 0;
}
