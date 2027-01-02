// Host-only regression tests. No block-device access.
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <vector>
#include "../SlotSwitch.h"

constexpr unsigned N=100, B=4096;
using Block=std::array<uint8_t,B>;
using Disk=std::array<Block,N>;
static std::array<Disk,8> disks;
static std::array<bool,8> present;
static std::array<uint8_t,B> staging;
static std::vector<unsigned> writes;
static unsigned faultAt=0, corruptAt=0;
static bool shortCapacity=false, badList=false, unreadable=false;
struct { bool ready=true, poisoned=false; } gHost;
static bool gHostPanic=false;
constexpr uint32_t kDataMax=4096;
using IOReturn=int;
constexpr IOReturn kIOReturnSuccess=0,kIOReturnBadArgument=1;
struct UfsSlot { uint8_t *data; };
static UfsSlot hostSlotTake(bool *pooled) { *pooled=true; return {staging.data()}; }
static void hostSlotGive(const UfsSlot&,bool) {}
static void IOLog(const char *,...) {}
static void putBe(uint8_t *p,uint32_t x) { for (unsigned i=0;i<4;++i) p[i]=uint8_t(x>>(24-i*8)); }
static bool failMiddle=false, oversized=false;
static IOReturn hostRead4k(uint8_t lun,uint64_t lba,uint32_t n,void *out) {
  if (failMiddle && lun==5 && lba<=50 && lba+n>50) return kIOReturnBadArgument;
  if (!present[lun] || lba+n>N || (unreadable && lun==5)) return kIOReturnBadArgument;
  for(unsigned i=0;i<n;++i) memcpy(static_cast<uint8_t*>(out)+B*i,disks[lun][lba+i].data(),B);
  return 0;
}
static IOReturn hostScsiDir(const UfsSlot &s,uint8_t lun,const uint8_t *cdb,unsigned len,
                           unsigned dir,uint32_t bytes,uint32_t,uint32_t *status) {
  if (cdb[0]==0xa0) {
    assert(len==12 && bytes==cdb[9] && bytes>=16 && bytes<=72 && dir==2 && lun==0);
    *status=0;
    memset(s.data,0,72);
    for(unsigned i=0;i<8;++i) if(present[i]) {
      if(9u+s.data[3]<bytes) s.data[9+s.data[3]]=uint8_t(i);
      s.data[3]+=8;
    }
    if(badList) s.data[3]=65;
    if(!badList) assert(bytes<=8u+s.data[3]);
    return 0;
  }
  assert(len==10);
  *status=0;
  if(!present[lun]) return kIOReturnBadArgument;
  if(cdb[0]==0x25) {
    assert(dir==2 && bytes==8);
    putBe(s.data,(oversized && lun==5) ? 256u : N-1-(shortCapacity?1:0)); putBe(s.data+4,B);
    return 0;
  }
  assert(cdb[0]==0x2a && cdb[1]==8 && dir==1 && bytes==B && cdb[7]==0 && cdb[8]==1);
  const unsigned lba=(uint32_t(cdb[2])<<24)|(uint32_t(cdb[3])<<16)|(uint32_t(cdb[4])<<8)|cdb[5];
  assert(lun==4 || lun==5); assert(lba==1 || (lba>=2 && lba<=5) || (lba>=95 && lba<=99));
  writes.push_back(lba);
  if(faultAt && writes.size()==faultAt) {
    // Model a partial write reported as failed, even if some data changed.
    memcpy(disks[lun][lba].data(),s.data,128);
    return kIOReturnBadArgument;
  }
  memcpy(disks[lun][lba].data(),s.data,B);
  if(corruptAt && writes.size()==corruptAt) disks[lun][lba][0]^=1;
  return 0;
}
#include "../SlotSwitchNative.inc"

// Simulation only. All transport functions in this translation unit use mock disks.


static int simulate_slot_transaction(int slot) {
  // Keep the complete read/validate/write/read-back transaction exclusive.
  static unsigned busy = 0;
  if (__atomic_exchange_n(&busy,1u,__ATOMIC_ACQ_REL)) return -17;
  struct Unlock {
    unsigned *flag;
    ~Unlock() { __atomic_store_n(flag,0u,__ATOMIC_RELEASE); }
  } unlock{&busy};
  if (!gHost.ready || gHost.poisoned || gHostPanic || slot != 1) return -18;

  // Enumerate first. A failed probe cannot establish that a LUN is absent.
  uint8_t list[72]={};
  // RootCommands rejects residual transfers. Read the minimum legal response
  // first, then request exactly the advertised length and check consistency.
  auto inventory = [&](uint8_t size) {
    const uint8_t cmd[12]={0xa0,0,0,0,0,0,0,0,0,size,0,0};
    bool pooled=false;
    const UfsSlot query=hostSlotTake(&pooled);
    uint32_t result=0;
    const IOReturn rc=hostScsiDir(query,0,cmd,12,2,size,10000000u,&result);
    if (rc==kIOReturnSuccess && !result) memcpy(list,query.data,size);
    hostSlotGive(query,pooled);
    return rc==kIOReturnSuccess && !result && !list[0] && !list[1] && !list[2] &&
           list[3] && list[3]<=64 && !(list[3]%8);
  };
  if (!inventory(16)) return -19;
  uint8_t prefix[16];
  memcpy(prefix,list,16);
  if (!inventory(uint8_t(8+prefix[3])) || memcmp(prefix,list,16)) return -19;
  unsigned mask=0;
  for (unsigned pos=8;pos<8u+list[3];pos+=8) {
    if (list[pos] || list[pos+1]>=8) return -19;
    for (unsigned j=2;j<8;++j) if (list[pos+j]) return -19;
    const unsigned bit=1u<<list[pos+1];
    if (mask&bit) return -19;
    mask|=bit;
  }
  auto capacity = [](uint8_t lun,uint64_t *last) -> bool {
    if (!gHost.ready || gHost.poisoned || gHostPanic || !lun || lun>=8 || !last) return false;
    const uint8_t cdb[10]={0x25,0,0,0,0,0,0,0,0,0}; // READ CAPACITY(10)
    bool pooled;
    const UfsSlot cmdSlot=hostSlotTake(&pooled);
    uint32_t scsi=0;
    const IOReturn status=hostScsiDir(cmdSlot,lun,cdb,10,2,8u,10000000u,&scsi);
    bool ok=false;
    if (status==kIOReturnSuccess && !scsi) {
      const uint8_t *p=cmdSlot.data;
      const uint32_t end=(uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3];
      const uint32_t block=(uint32_t(p[4])<<24)|(uint32_t(p[5])<<16)|(uint32_t(p[6])<<8)|p[7];
      ok=block==4096u && end!=0xffffffffu;
      if (ok) *last=end;
    }
    hostSlotGive(cmdSlot,pooled);
    return ok;
  };
  auto rd = [](uint8_t lun, uint64_t lba, uint32_t count, void *dst) -> bool {
    return hostRead4k(lun,lba,count,dst)==kIOReturnSuccess;
  };
  // Only the template's validated GPT header/entry-array blocks reach this
  // callback. No other kernel entry point can invoke it. Stage each write
  // through the driver's existing slot DMA buffer; use the validated LUN,
  // not the hard-coded LUN 0 of the ordinary userdata/log writer.
  auto wr = [](uint8_t lun,uint64_t lba,uint32_t count,const void *src) -> bool {
    if (!gHost.ready || gHost.poisoned || gHostPanic || !src || !count || count>4 ||
        !lun || lun>=8 || lba<1 || lba>0xffffffffULL ||
        count-1>0xffffffffULL-lba || kDataMax<4096) return false;
    const uint8_t *data=static_cast<const uint8_t *>(src);
    for (uint32_t i=0;i<count;++i) {
      if (gHost.poisoned || gHostPanic || !gHost.ready) return false;
      const uint32_t block=static_cast<uint32_t>(lba+i);
      bool pooled;
      const UfsSlot cmdSlot=hostSlotTake(&pooled);
      memcpy(cmdSlot.data,data+i*4096u,4096u);
      const uint8_t cdb[10]={0x2a,0x08,uint8_t(block>>24),uint8_t(block>>16),
                            uint8_t(block>>8),uint8_t(block),0,0,1,0};
      uint32_t scsi=0;
      const IOReturn status=hostScsiDir(cmdSlot,lun,cdb,10,1,4096u,15000000u,&scsi);
      hostSlotGive(cmdSlot,pooled);
      if (status!=kIOReturnSuccess || scsi) {
        IOLog("NativeUfs slot switch: LUN=%u LBA=%u IOReturn=0x%08x SCSI=0x%04x\n",
              unsigned(lun),unsigned(block),unsigned(status),unsigned(scsi));
        return false; // No retry after a potentially partial write.
      }
    }
    return true;
  };
  const int rcSlot=ss_set_active_slot(slot,mask,capacity,rd,wr);
  if (rcSlot==-21) IOLog("Slot selection refused: nonempty LUN has invalid primary GPT\n");
  if (rcSlot==-22) IOLog("Slot selection refused: cannot verify blank LUN within scan limit\n");
  if (rcSlot==-23) IOLog("Slot selection refused: incomplete blank LUN read\n");
  return rcSlot;
}


static void le64(uint8_t *p,uint64_t x) { ss_put_le32(p,uint32_t(x)); ss_put_le32(p+4,uint32_t(x>>32)); }
static void entry(uint8_t *e,const char *name,uint64_t first,uint64_t last,uint8_t id,uint8_t attr) {
  e[0]=1;e[16]=id;le64(e+32,first);le64(e+40,last);e[54]=attr;
  for(unsigned i=0;name[i];++i)e[56+2*i]=uint8_t(name[i]);
}
static void header(Block &h,unsigned current,unsigned alt,unsigned entries,uint32_t crc) {
  memcpy(h.data(),"EFI PART",8);ss_put_le32(h.data()+8,0x10000);ss_put_le32(h.data()+12,92);
  le64(h.data()+24,current);le64(h.data()+32,alt);le64(h.data()+40,6);le64(h.data()+48,94);
  h[56]=9;le64(h.data()+72,entries);ss_put_le32(h.data()+80,128);ss_put_le32(h.data()+84,128);
  ss_put_le32(h.data()+88,crc);ss_put_le32(h.data()+16,ss_crc32(h.data(),92,true));
}
static void setup(unsigned lun=4,uint8_t aAttr=0x7f,uint8_t bAttr=0x02) {
  present.fill(false);present[lun]=true;writes.clear();faultAt=corruptAt=0;shortCapacity=false;
  disks={};gHost.ready=true;gHost.poisoned=false;gHostPanic=false;
  std::array<uint8_t,4*B> array{};
  entry(array.data(),"boot_a",10,19,1,aAttr);entry(array.data()+128,"boot_b",30,39,2,bAttr);
  const uint32_t crc=ss_crc32(array.data(),array.size());
  for(unsigned i=0;i<4;++i) {
    memcpy(disks[lun][2+i].data(),array.data()+i*B,B);
    memcpy(disks[lun][95+i].data(),array.data()+i*B,B);
  }
  header(disks[lun][1],1,99,2,crc);header(disks[lun][99],99,1,95,crc);
}
static bool valid(unsigned h,unsigned e,unsigned lun=4) {
  uint32_t hs,ec,es,crc;uint64_t alt,lba;std::array<uint8_t,4*B> entries{};
  if(!ss_header_ok(disks[lun][h].data(),&hs,&alt,&lba,&ec,&es,&crc)||lba!=e) return false;
  if(hostRead4k(lun,e,4,entries.data()))return false;
  return ss_crc32(entries.data(),ec*es)==crc;
}
int main() {
  setup();
  assert(native_ufs_set_active_slot(0)==-24 && native_ufs_set_active_slot(1)==-24);
  assert(native_ufs_set_active_slot(-1)==-24 && writes.empty());
  puts("PASS native selector refuses both slots and invalid targets without writes");
  for(unsigned extra=1;extra<=5;extra+=4) {
    setup();present[extra]=true;
    assert(simulate_slot_transaction(1)==0 && writes.size()==10);
    assert(valid(1,2) && valid(99,95) && disks[4][2][182]==0x3f);
    for(unsigned i=0;i<N;++i) assert(disks[extra][i]==Block{});
  }
  puts("PASS blank LUN 1 or 5 with boot LUN 4, no changes to blank media");
  for(unsigned pos=0;pos<N;++pos) {
    setup();present[5]=true;disks[5][pos][B-1]=1;
    assert(simulate_slot_transaction(1)==-21 && writes.empty());
  }
  setup();present[5]=true;disks[5]=disks[4];disks[5][1]=Block{};
  assert(simulate_slot_transaction(1)==-21 && writes.empty());
  setup();present[5]=true;failMiddle=true;
  assert(simulate_slot_transaction(1)==-23 && writes.empty());failMiddle=false;
  setup();present[5]=true;oversized=true;
  assert(simulate_slot_transaction(1)==-22 && writes.empty());oversized=false;
  puts("PASS all 100 nonzero positions, lost primary, read failure and scan limit refused before writes");
  setup(4,0x7f,0x82);assert(simulate_slot_transaction(1)==-20&&writes.empty());
  setup(4,0xff,0x02);assert(simulate_slot_transaction(1)==-20&&writes.empty());
  puts("PASS unbootable target or fallback blocked without writes");
  setup();assert(simulate_slot_transaction(1)==0);
  assert((writes==std::vector<unsigned>{95,96,97,98,99,2,3,4,5,1}));
  assert(valid(1,2)&&valid(99,95));assert(disks[4][2][54]==0x42 && disks[4][2][128+54]==0x3f);
  assert(disks[4][95]==disks[4][2]);writes.clear();assert(simulate_slot_transaction(1)==0&&writes.empty());
  puts("PASS valid nonzero LUN, backup-first, both CRCs, already-selected no writes");
  setup();disks[4][95][5]^=1;assert(simulate_slot_transaction(1)==-14&&writes.empty());
  setup();disks[4][99][16]^=1;assert(simulate_slot_transaction(1)==-3&&writes.empty());
  setup();shortCapacity=true;assert(simulate_slot_transaction(1)==-19&&writes.empty());
  setup();badList=true;assert(simulate_slot_transaction(1)==-19&&writes.empty());badList=false;
  setup();present[5]=true;unreadable=true;assert(simulate_slot_transaction(1)==-19&&writes.empty());unreadable=false;
  setup();present[5]=true;disks[5]=disks[4];disks[5][2][0]^=1;
  assert(simulate_slot_transaction(1)==-19&&writes.empty());
  puts("PASS malformed inventory, unreadable second LUN and corrupt second table refused without writes");
  setup(0);assert(simulate_slot_transaction(1)==-11&&writes.empty());
  setup();present[5]=true;disks[5]=disks[4];assert(simulate_slot_transaction(1)==-12&&writes.empty());
  setup();assert(simulate_slot_transaction(0)==-18&&writes.empty());
  setup();
  entry(disks[4][2].data()+256,"other",12,16,3,0);
  std::array<uint8_t,4*B> altered{};
  for (unsigned i=0;i<4;++i) {
    memcpy(altered.data()+i*B,disks[4][2+i].data(),B);
    disks[4][95+i]=disks[4][2+i];
  }
  header(disks[4][1],1,99,2,ss_crc32(altered.data(),altered.size()));
  header(disks[4][99],99,1,95,ss_crc32(altered.data(),altered.size()));
  assert(simulate_slot_transaction(1)==-13&&writes.empty());
  puts("PASS mirror corruption, header corruption, wrong capacity, LUN0, ambiguous pair, wrong target, overlapping partition all refuse before writing");
  for(unsigned attempt=1;attempt<=10;++attempt) {
    setup();faultAt=attempt;assert(simulate_slot_transaction(1)!=0);
    assert(writes.size()==attempt);
    assert(valid(1,2)||valid(99,95));
    if(attempt<=5) assert(valid(1,2));
    else assert(valid(99,95));
  }
  puts("PASS ten injected partial-write failures; no continued writes; at least one valid GPT");
  setup();corruptAt=5;assert(simulate_slot_transaction(1)==-16);assert(writes.size()==5&&valid(1,2));
  setup();corruptAt=10;assert(simulate_slot_transaction(1)==-10);assert(writes.size()==10&&valid(99,95));
  puts("PASS both backup and primary read-back failure injection");
  setup();gHost.poisoned=true;assert(simulate_slot_transaction(1)==-18&&writes.empty());
  setup();gHostPanic=true;assert(simulate_slot_transaction(1)==-18&&writes.empty());
  puts("PASS poisoned and panic hosts rejected");
}
