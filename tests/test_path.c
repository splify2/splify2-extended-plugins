#define _GNU_SOURCE
#include "path.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static void write_file(const char *file,const char *value,size_t n){FILE *f=fopen(file,"wb");assert(f);assert(!fchmod(fileno(f),0600));assert(fwrite(value,1,n,f)==n);assert(!fclose(f));}
int main(void){
 char dir[]="/tmp/recheck-path-XXXXXX";assert(mkdtemp(dir));char file[128],link[128];
 snprintf(file,sizeof(file),"%s/path",dir);snprintf(link,sizeof(link),"%s/link",dir);
 struct dpi_path out={0};write_file(file,"4294967295 pppoe-wan\n",21);
 assert(!dpi_path_read(file,&out)&&out.epoch==UINT32_MAX&&!strcmp(out.interface,"pppoe-wan"));
 write_file(file,"2 -",3);assert(!dpi_path_read(file,&out)&&out.epoch==2&&!out.interface[0]);
 const char *bad[]={"0 lo","01 lo","4294967296 lo","1 lo extra","1 lo\n\n","1 ","1 interface-too-long","-1 lo","1 lo;","1 lo\r\n"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i){write_file(file,bad[i],strlen(bad[i]));assert(dpi_path_read(file,&out)<0&&out.epoch==2);}
 write_file(file,"1 lo\0",5);assert(dpi_path_read(file,&out)<0);
 write_file(file,"1 lo\n",5);assert(!chmod(file,0666));assert(dpi_path_read(file,&out)<0);assert(!chmod(file,0600));
 assert(!symlink(file,link));assert(dpi_path_read(link,&out)<0);assert(!unlink(link));
 assert(!mkfifo(link,0600));assert(dpi_path_read(link,&out)<0);assert(!unlink(link));
 assert(!unlink(file));assert(!rmdir(dir));puts("bounded path file validation passed");return 0;
}
