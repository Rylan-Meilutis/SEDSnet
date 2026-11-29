use super::*;
#[test]
fn immutable_template_metadata_stays_small_in_both_packet_store_modes() {
    assert!(size_of::<SideHeaderTemplate>() <= size_of::<Arc<[u8]>>() + 24);
}
#[test]
fn clones_share_the_header() {
    let view = SideHeaderTemplateView {
        hash: 77,
        base_flags: 5,
        header: &[1, 2, 3, 9, 8],
    };
    let owned = view.into_owned();
    let clone = owned.clone();
    assert!(Arc::ptr_eq(&owned.header, &clone.header));
    drop(owned);
    assert_eq!(clone.header(), &[1, 2, 3, 9, 8]);
    assert_eq!((clone.hash, clone.base_flags), (77, 5));
}
