"""Use the Go driver's 1100-byte identity markers in the Linux C probe."""
from pathlib import Path

path = Path('out/meter-peer.c')
s = path.read_text()


def edit(old, new):
    global s
    if s.count(old) != 1:
        raise ValueError(f'Native probe changed near {old!r}')
    s = s.replace(old, new)


edit('#include <inttypes.h>', '''#include <inttypes.h>
#include <string.h>
#include <stdlib.h>
#include <endian.h>''')
edit('REQUIRE(mq_now()<start);', '''size_t words=65536;
 uint64_t *seen=(!stream && !tx) ? calloc(words,sizeof(*seen)) : NULL;
 REQUIRE(stream || tx || seen);
 uint64_t duplicates=0,deliveries=0;
 REQUIRE(mq_now()<start);''')
edit('int ok=mq_send_datagram(p,data,1100);','''
      uint64_t id=htole64(bytes/1100),tail=~id;
      memcpy(data,&id,8);
      memcpy(data+1092,&tail,8);
      int ok=mq_send_datagram(p,data,1100);''')
edit('REQUIRE(stream || n==1100);bytes+=n;', '''REQUIRE(stream || n==1100);
       if(!stream) {
          uint64_t id,tail;
          memcpy(&id,data,8);
          memcpy(&tail,data+1092,8);
          REQUIRE(tail==~id);
          id=le64toh(id);
          size_t idx=id>>6;
          if(idx>=words) {
              size_t old=words;
              while(idx>=words) {
                  REQUIRE(words<=SIZE_MAX/2/sizeof(*seen));
                  words*=2;
              }
              seen=realloc(seen,words*sizeof(*seen));
              REQUIRE(seen);
              memset(seen+old,0,(words-old)*sizeof(*seen));
          }
          uint64_t bit=UINT64_C(1)<<(id&63);
          if(seen[idx]&bit){duplicates++;continue;}
          seen[idx]|=bit;
          deliveries++;
       }
       bytes+=n;''')
edit('printf("GROUPS ',r'''if(seen) {
      printf("UNIQUE %"PRIu64" DUPLICATES %"PRIu64" DELIVERIES %"PRIu64"\n",bytes/1100,duplicates,deliveries);
      free(seen);
 }
 printf("GROUPS ''')
path.write_text(s)
