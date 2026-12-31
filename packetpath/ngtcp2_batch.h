/* Synchronous scatter/gather. Only the copied bytes outlive mq_sendv. */
typedef struct {
    const uint8_t *base;
    size_t body, head;
} mq_part;
int64_t mq_sendv(mq_engine *p, const mq_part *v, size_t count,
                 const uint8_t *headers, size_t available);
mq_datagram *mq_take_rx(mq_engine *p);
void mq_return_rx(mq_engine *p, mq_datagram *first);
