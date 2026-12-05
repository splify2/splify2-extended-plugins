#include "probe.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
 struct dpi_probes resources={0};
 const char *invalid[]={"http://dpi.test/file","https://user:pass@dpi.test/file","https://dpi.test/\r\nInjected: yes","https://*.test/file","https://dpi.test:0/file","https://dpi.test:65536/file","https://dpi.test/file#fragment"};
 for(unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i)assert(dpi_probe_resource_add(&resources,invalid[i])<0&&!resources.resource_count);
 assert(!dpi_probe_resource_add(&resources,"https://DPI.test:8443/file%20name"));
 assert(!strcmp(resources.resources[0].host,"dpi.test")&&!strcmp(resources.resources[0].path,"/file%20name")&&resources.resources[0].port==8443);
 struct dpi_target target={.proto=6,.port=8443};strcpy(target.host,"dpi.test");
 assert(dpi_probe_resource_known(&resources,&target));target.port=443;assert(!dpi_probe_resource_known(&resources,&target));
 target.port=8443;target.proto=17;assert(!dpi_probe_resource_known(&resources,&target));
 assert(dpi_probe_resource_add(&resources,"https://dpi.test:8443/other")<0);
 assert(!dpi_probe_resource_add(&resources,"https://one.test/file"));
 assert(!dpi_probe_resource_add(&resources,"https://two.test/file"));
 assert(!dpi_probe_resource_add(&resources,"https://three.test/file"));
 assert(dpi_probe_resource_add(&resources,"https://four.test/file")<0&&resources.resource_count==4);
 const char *body="3\r\nabc\r\n2;v=x\r\nde\r\n0\r\nX-Key: ok\r\n\r\n";
 for(size_t cut=0;cut<=strlen(body);++cut){struct dpi_probe p={.chunked=true};
  assert(!dpi_probe_body(&p,(const uint8_t *)body,cut));
  assert(!dpi_probe_body(&p,(const uint8_t *)body+cut,strlen(body)-cut));
  assert(p.chunk_done&&p.body_bytes==5);
  assert(dpi_probe_body(&p,(const uint8_t *)"x",1)==-1);
 }
 const char *bad[]={"z\r\n","10000000000000000\r\n","1\r\naX","0\r\nbad\r\n","1\r\na\rX"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i){struct dpi_probe p={.chunked=true};assert(dpi_probe_body(&p,(const uint8_t *)bad[i],strlen(bad[i]))==-1);}
 struct dpi_probe partial={.chunked=true};assert(!dpi_probe_body(&partial,(const uint8_t *)"3\r\nab",5));assert(!partial.chunk_done&&partial.body_bytes==2);
 struct dpi_probe fixed={.length_known=true,.content_length=3};assert(!dpi_probe_body(&fixed,(const uint8_t *)"abc",3));assert(dpi_probe_body(&fixed,(const uint8_t *)"d",1)==-1);
 puts("chunked framing tests passed");return 0;
}
