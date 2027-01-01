// Included in the single-threaded Linux reference only, after lab_meter.h.
#include <sys/resource.h>
#include <sys/time.h>
#include <signal.h>
#include <ucontext.h>
#include <errno.h>
#include <dlfcn.h>

static const char *nq_names[] = {
    "ack_process","ack_track","sent_record","datagram_dispatch",
    "pack_aggregate","udp_write","recvmsg","recvmsg_empty","poll_wait",
    "handle_large","handle_small","enqueue","verify_delivery"
};
static struct { unsigned long long calls, units, ns; } nq_stats[sizeof(nq_names)/sizeof(*nq_names)];
static struct rusage nq_before;

unsigned long long nq_tick(void) {
    return lab_sample() ? lab_clock() : 0;
}
void nq_tock(int id, unsigned long long start, int units) {
    if(!start || units<=0)return;
    int saved=errno;
    nq_stats[id].ns+=lab_clock()-start;
    nq_stats[id].calls++;
    nq_stats[id].units+=units;
    errno=saved;
}

// Sample user PCs without requiring access to kernel perf events. Symbolize
// only after the timed interval. The executable is linked at fixed addresses.
static volatile sig_atomic_t nq_samples;
static volatile uintptr_t nq_pc[4096];
static void nq_signal(int sig, siginfo_t *si, void *ctx) {
    (void)sig; (void)si;
    sig_atomic_t i=nq_samples;
    if(i<4096) {
        nq_pc[i]=(uintptr_t)((ucontext_t*)ctx)->uc_mcontext.gregs[REG_RIP];
        nq_samples=i+1;
    }
}
static void nq_begin(void) {
    struct sigaction action={0};
    action.sa_flags=SA_SIGINFO|SA_RESTART;
    action.sa_sigaction=nq_signal;
    sigemptyset(&action.sa_mask);
    struct itimerval timer={{0,10000},{0,10000}};
    if(sigaction(SIGPROF,&action,NULL) || setitimer(ITIMER_PROF,&timer,NULL)
       || getrusage(RUSAGE_SELF,&nq_before))abort();
}
static long long nq_us(struct timeval a,struct timeval b){
    return (a.tv_sec-b.tv_sec)*1000000LL+a.tv_usec-b.tv_usec;
}
static void nq_end(const char *direction,const char *role) {
    struct rusage after;
    struct itimerval off={0};
    if(getrusage(RUSAGE_SELF,&after) || setitimer(ITIMER_PROF,&off,NULL))abort();
    printf("USAGE user_us=%lld system_us=%lld voluntary=%ld involuntary=%ld\n",
        nq_us(after.ru_utime,nq_before.ru_utime),nq_us(after.ru_stime,nq_before.ru_stime),
        after.ru_nvcsw-nq_before.ru_nvcsw,after.ru_nivcsw-nq_before.ru_nivcsw);
    for(size_t i=0;i<sizeof(nq_names)/sizeof(*nq_names);i++){
        if(!nq_stats[i].units)continue;
        printf("STAGE %s samples=%llu units=%llu ns_per_call=%.1f ns_per_unit=%.1f\n",
               nq_names[i],nq_stats[i].calls,nq_stats[i].units,
               (double)nq_stats[i].ns/nq_stats[i].calls,(double)nq_stats[i].ns/nq_stats[i].units);
    }
    char path[80];
    snprintf(path,sizeof(path),"ngtcp2-%s-%s.pc",direction,role);
    FILE *f=fopen(path,"w");
    if(!f)abort();
    for(int i=0;i<nq_samples;i++){
        Dl_info info;
        const char *name=dladdr((void*)nq_pc[i],&info) && info.dli_sname ? info.dli_sname : "unknown";
        fprintf(f,"%lx %s\n",(unsigned long)nq_pc[i],name);
    }
    if(fclose(f))abort();
}
