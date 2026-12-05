//! Console log codes (audit-api-spec.md §9.4): Pro's, and ours from `iop` 23 and `typ` 4.
pub const TYP_GROUP: i16 = 0;
pub const TYP_USER: i16 = 1;
pub const TYP_DEVICE: i16 = 2;
pub const TYP_ADDRESS_BOOK: i16 = 3;
pub const TYP_POLICY: i16 = 4;
pub const TYP_AUDIT: i16 = 5;

pub const IOP_ADD_GROUP: i16 = 1;
pub const IOP_ADD_USER: i16 = 2;
pub const IOP_DELETE_GROUPS: i16 = 4;
pub const IOP_DISCONNECT_DEVICE: i16 = 5;
pub const IOP_ENABLE_USERS: i16 = 6;
pub const IOP_DISABLE_USERS: i16 = 7;
pub const IOP_ENABLE_DEVICES: i16 = 8;
pub const IOP_DISABLE_DEVICES: i16 = 9;
pub const IOP_UPDATE_GROUP: i16 = 10;
pub const IOP_UPDATE_USER: i16 = 11;
pub const IOP_DELETE_USER: i16 = 13;
pub const IOP_ADD_ADDRESS_BOOK: i16 = 15;
pub const IOP_DELETE_ADDRESS_BOOK: i16 = 16;
pub const IOP_CHANGE_ADDRESS_BOOK_NAME: i16 = 17;
pub const IOP_ADD_AB_PERMISSION: i16 = 20;
pub const IOP_DELETE_AB_PERMISSION: i16 = 21;
pub const IOP_PROMOTE_ADMIN: i16 = 23;
pub const IOP_DEMOTE_ADMIN: i16 = 24;
pub const IOP_UPDATE_POLICY: i16 = 25;
pub const IOP_REPUSH_POLICY: i16 = 26;
pub const IOP_RESET_DEVICE_KEY: i16 = 27;
pub const IOP_DEVICE_KEY_CHANGED: i16 = 28;
pub const IOP_ADMIT_DEVICE: i16 = 29;
pub const IOP_REJECT_DEVICE: i16 = 30;
pub const IOP_SET_DEVICE_PENDING: i16 = 31;
pub const IOP_UPDATE_AUDIT_RETENTION: i16 = 32;
pub const IOP_UPDATE_AUDIT_EXPORT: i16 = 33;
pub const IOP_START_AUDIT_EXPORT: i16 = 34;
pub const IOP_STOP_AUDIT_EXPORT: i16 = 35;
pub const IOP_MOVE_AUDIT_EXPORT: i16 = 36;
pub const IOP_TEST_AUDIT_EXPORT: i16 = 37;

/// The console log `iop` of a change to admission state `a`.
pub fn iop_for_admission(a: crate::Admission) -> i16 {
    match a {
        crate::Admission::Admitted => IOP_ADMIT_DEVICE,
        crate::Admission::Rejected => IOP_REJECT_DEVICE,
        crate::Admission::Pending => IOP_SET_DEVICE_PENDING,
    }
}
