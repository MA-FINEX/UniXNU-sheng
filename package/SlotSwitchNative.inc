// SPDX-License-Identifier: BSD-2-Clause-Patent
// Included once at the end of pinned ShengUfs NativeUfs.cpp by the package
// workflow, NOT a public/general UFS write API. Existing hostWrite4k's LUN0
// userdata/log allowlist is unchanged.
#include "SlotSwitch.h"

extern "C" int native_ufs_set_active_slot(int slot) {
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
