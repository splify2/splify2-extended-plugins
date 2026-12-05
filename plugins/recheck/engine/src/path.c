#define _GNU_SOURCE
#include "path.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int dpi_path_read(const char *file,struct dpi_path *out) {
 int fd=open(file,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return -1;
 struct stat st;char bytes[33];int error=0;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&0022)||st.st_size<3||st.st_size>32){error=EINVAL;goto done;}
 ssize_t n;do{n=read(fd,bytes,sizeof(bytes));}while(n<0&&errno==EINTR);
 if(n!=st.st_size){error=n<0?errno:EINVAL;goto done;}
 size_t length=(size_t)n;if(bytes[length-1]=='\n')--length;
 struct dpi_path path={0};size_t i=0;
 if(bytes[0]<'1'||bytes[0]>'9'){error=EINVAL;goto done;}
 for(;i<length&&bytes[i]>='0'&&bytes[i]<='9';++i){
  unsigned digit=(unsigned)(bytes[i]-'0');
  if(path.epoch>(UINT32_MAX-digit)/10){error=ERANGE;goto done;}
  path.epoch=path.epoch*10+digit;
 }
 if(i==length||bytes[i++]!=' '||length-i==0||length-i>=sizeof(path.interface)){error=EINVAL;goto done;}
 if(length-i==1&&bytes[i]=='-'){*out=path;goto done;}
 for(size_t j=i;j<length;++j){char c=bytes[j];
  if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'||c==':')){error=EINVAL;goto done;}
 }
 memcpy(path.interface,bytes+i,length-i);*out=path;
 done:close(fd);if(error){errno=error;return -1;}return 0;
}
int dpi_pid_write(const char *file) {
 char stat[1024],temp[288],record[96];
 if(strlen(file)>254){errno=ENAMETOOLONG;return -1;}
 int fd=open("/proc/self/stat",O_RDONLY|O_CLOEXEC);if(fd<0)return -1;
 ssize_t n=read(fd,stat,sizeof(stat)-1);int saved=errno;close(fd);
 if(n<=0){errno=n<0?saved:EINVAL;return -1;}stat[n]=0;
 char *p=strrchr(stat,')');if(!p){errno=EINVAL;return -1;}p++;
 for(unsigned field=3;field<22;++field){while(*p==' ')++p;while(*p&&*p!=' ')++p;}
 while(*p==' ')++p;
 char *end=p;while(*end>='0'&&*end<='9')++end;
 if(end==p||*end!=' '){errno=EINVAL;return -1;}*end=0;
 int length=snprintf(record,sizeof(record),"%ld %s\n",(long)getpid(),p);
 if(length<0||(size_t)length>=sizeof(record)){errno=EINVAL;return -1;}
 snprintf(temp,sizeof(temp),"%s.tmp.%ld",file,(long)getpid());
 fd=open(temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return -1;
 ssize_t wrote=write(fd,record,(size_t)length);saved=errno;
 if(close(fd)&&wrote==length){wrote=-1;saved=errno;}
 if(wrote!=length){unlink(temp);errno=wrote<0?saved:EIO;return -1;}
 if(rename(temp,file)){saved=errno;unlink(temp);errno=saved;return -1;}return 0;
}
