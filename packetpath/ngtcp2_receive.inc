    /* Same socket work quantum as the old recvmsg loop. Never wait for a
     * second message. Each entry can be a complete UDP_GRO superpacket. */
    if (!p->rx_msg[0].msg_hdr.msg_iov) {
        for (unsigned i = 0; i < MQ_BATCH; ++i) {
            p->rx_iov[i].iov_base = p->input[i];
            p->rx_iov[i].iov_len = sizeof(p->input[i]);
            p->rx_msg[i].msg_hdr.msg_iov = &p->rx_iov[i];
            p->rx_msg[i].msg_hdr.msg_iovlen = 1;
            p->rx_msg[i].msg_hdr.msg_control = p->rx_ctrl[i].data;
            p->rx_msg[i].msg_hdr.msg_controllen = sizeof(p->rx_ctrl[i].data);
        }
    }
    int received;
    do {
        p->rx_calls++;
        received = recvmmsg(p->fd, p->rx_msg, MQ_BATCH, MSG_DONTWAIT, NULL);
    } while (received < 0 && errno == EINTR);
    if (received < 0 && errno != EAGAIN && errno != EWOULDBLOCK) goto fail;
    if (received > 0) {
        p->rx_messages += received;
        p->rx_nonempty++;
        if ((unsigned)received > p->rx_mmsg_peak) p->rx_mmsg_peak = received;
    }
    for (int i = 0; i < received; ++i) {
        ssize_t n = p->rx_msg[i].msg_len;
        struct msghdr m = p->rx_msg[i].msg_hdr;
        p->rx_msg[i].msg_hdr.msg_controllen = sizeof(p->rx_ctrl[i].data);
        p->rx_msg[i].msg_hdr.msg_flags = 0;
