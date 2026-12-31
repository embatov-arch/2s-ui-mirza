/* Called under EventConn.mu. Preserve accepted prefixes across backpressure.
 * The view has no knowledge of TUIC, addresses or fragment numbering. */
int64_t mq_sendv(mq_engine *p, const mq_part *v, size_t count,
                 const uint8_t *headers, size_t available) {
    size_t limit = mq_max_datagram(p), n = 0;
    int invalid = 0;
    for (; n < count; ++n) {
        size_t h = v[n].head, b = v[n].body;
        if (h > available || h > limit || b > limit - h || !h ||
            (b && !v[n].base)) {
            invalid = 1;
            break;
        }
        mq_datagram *d = dgram_new(p);
        if (!d) break;
        memcpy(d->data, headers, h);
        if (b) memcpy(d->data + h, v[n].base, b);
        d->len = h + b;
        dgram_push(&p->tx_dhead, &p->tx_dtail, d);
        headers += h;
        available -= h;
    }
    p->vtx_calls++;
    if (n) {
        p->vtx_batches++;
        p->vtx_frames += n;
        if (n > p->vtx_peak) p->vtx_peak = n;
        if (n < count) p->vtx_partial++;
    }
    return invalid && !n ? -1 : (int64_t)n;
}

/* Return the complete current list. It stays live until mq_return_rx. */
mq_datagram *mq_take_rx(mq_engine *p) {
    p->vrx_calls++;
    mq_datagram *first = p->rx_dhead;
    p->rx_dhead = p->rx_dtail = NULL;
    return first;
}
void mq_return_rx(mq_engine *p, mq_datagram *first) {
    size_t n = 0;
    while (first) {
        mq_datagram *next = first->next;
        dgram_recycle(p, first);
        first = next;
        n++;
    }
    p->vrx_batches++;
    p->vrx_frames += n;
    if (n > p->vrx_peak) p->vrx_peak = n;
}

static void mq_report_vectors(const mq_engine *p) {
#define MQ_STAT(name, field) fprintf(stderr, #name "=%llu\n", (unsigned long long)p->field)
    MQ_STAT(VTX_CALLS, vtx_calls);
    MQ_STAT(VTX_BATCHES, vtx_batches);
    MQ_STAT(VTX_FRAMES, vtx_frames);
    MQ_STAT(VTX_PEAK, vtx_peak);
    MQ_STAT(VTX_PARTIAL, vtx_partial);
    MQ_STAT(VRX_CALLS, vrx_calls);
    MQ_STAT(VRX_BATCHES, vrx_batches);
    MQ_STAT(VRX_FRAMES, vrx_frames);
    MQ_STAT(VRX_PEAK, vrx_peak);
    MQ_STAT(NATIVE_RX_DROPS, rx_drops);
    MQ_STAT(RX_NONEMPTY, rx_nonempty);
    MQ_STAT(RX_MESSAGES, rx_messages);
    MQ_STAT(RX_MMSG_PEAK, rx_mmsg_peak);
#undef MQ_STAT
}
