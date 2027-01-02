// Slot ownership is not verified. Refuse before probing or writing UFS.
// Do not infer the installed OS from a fixed slot number.
extern "C" int native_ufs_set_active_slot(int) {
  return -24;
}
