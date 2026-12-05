/* Exercise the live engine control channel without networking or privileges. */
#define main live_main
#include "../src/live.c"
#undef main
#include <assert.h>
#include <fcntl.h>

static void request(struct live *l,int pair[2],char op,const char *expected) {
    char line[128]={0};
    assert(write(pair[0],&op,1)==1);
    assert(panel_command(l,pair[1])>0);
    assert(read(pair[0],line,sizeof(line)-1)==(ssize_t)strlen(expected));
    assert(!strcmp(line,expected));
}
int main(void) {
    static struct live l;
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    char path[]="/tmp/recheck-panel-XXXXXX";int file=mkstemp(path);assert(file>=0);close(file);
    l.queue.fd=dup(pair[0]);l.watch.fd=dup(pair[1]);
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)l.probes.legs[i].fd=-1;
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    struct dpi_cache_entry entry={.used=true,.target={.host="unit.example",.family=4,.proto=6,.path_epoch=42},.winner={.id=1},.expires_ms=1000};
    dpi_pick_restore(&l.picker,&entry);l.job=true;l.state_dirty=true;
    l.queue.received=4000000000ULL;l.queue.verdicts=4000000000ULL;l.watch.received=123;l.watch.verdicts=123;l.probes_started=5;
    request(&l,pair,'I',"4000000000 123 4000000123 5\n");
    char dir[]="/tmp/recheck-panel-dir-XXXXXX";assert(mkdtemp(dir));l.state=dir;request(&l,pair,'F',"error\n");assert(dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!rmdir(dir));l.state=path;l.migrations.jobs[0].stage=DPI_MIGRATION_QUERY;request(&l,pair,'F',"busy\n");assert(!access(path,F_OK));
    l.migrations.jobs[0].stage=DPI_MIGRATION_UNUSED;request(&l,pair,'F',"ok\n");
    assert(access(path,F_OK)<0 && errno==ENOENT);assert(!dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!l.job && !l.state_dirty && l.monitor.path_epoch==42 && fcntl(l.queue.fd,F_GETFD)>=0 && fcntl(l.watch.fd,F_GETFD)>=0);
    request(&l,pair,'I',"4000000000 123 4000000123 5\n");request(&l,pair,'F',"ok\n");
    dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);close(l.queue.fd);close(l.watch.fd);close(pair[0]);close(pair[1]);
    puts("live panel counters and checkpoint reset passed");return 0;
}
