// SPDX-License-Identifier: GPL-2.0-only
/*
 * Extended Raw L2 Fast Path implementation for openwsgnf.ko.
 *
 * Captures plain 0x8908 and 802.1Q 0x8100+0x8908 Ethernet II frames directly
 * via netdev_rx_handler_register (falling back to dev_add_pack when the device
 * already has an rx_handler, e.g. bridge/bond slave), delivers complete L2
 * frames into a lock-free mmap RX ring with poll()+NEED_WAKEUP event wakeup,
 * filters mixed-network noise without enabling IFF_PROMISC, and batch-flushes
 * outbound frames from the mmap TX ring through the preallocated sk_buff pool.
 */

#include "openwsgnf_internal.h"

#define OPENWSGNF_TX_BATCH_MAX 64u

void openwsgnf_fast_get_caps(struct openwsgnf_caps *caps)
{
    memset(caps, 0, sizeof(*caps));
    caps->magic = OPENWSGNF_ABI_MAGIC;
    caps->version = OPENWSGNF_ABI_VERSION;
    caps->features = OPENWSGNF_CAP_RAW_L2_RINGS |
                     OPENWSGNF_CAP_POLL_WAKEUP |
                     OPENWSGNF_CAP_RX_HANDLER |
                     OPENWSGNF_CAP_VLAN_8021Q |
                     OPENWSGNF_CAP_MIXED_FILTER |
                     OPENWSGNF_CAP_MCAST_CTRL |
                     OPENWSGNF_CAP_BATCH_TX;
    caps->default_slot_size = OPENWSGNF_FAST_DEFAULT_SLOT;
    caps->max_slot_size = OPENWSGNF_FAST_MAX_SLOT;
    caps->default_rx_entries = OPENWSGNF_FAST_DEFAULT_RX;
    caps->default_tx_entries = OPENWSGNF_FAST_DEFAULT_TX;
    caps->max_ring_entries = OPENWSGNF_FAST_MAX_RING;
    caps->meta_size = OPENWSGNF_FAST_META_SIZE;
}

static inline bool fast_sg_subfilter_allow(const struct openwsgnf_ctx *ctx,
                                           const u8 *frame,
                                           u32 len,
                                           bool is_vlan)
{
    u32 flags = ctx->fast_cfg.filter_flags;
    u32 op_off;

    if ((flags & (OPENWSGNF_FLT_DROP_SELF_SRC |
                  OPENWSGNF_FLT_SG_CONTROL_ONLY |
                  OPENWSGNF_FLT_SG_UNICAST_AUDIO)) == 0)
        return true;

    if ((flags & OPENWSGNF_FLT_DROP_SELF_SRC) &&
        ether_addr_equal(frame + 6, ctx->fast_local_mac))
        return false;

    if ((flags & (OPENWSGNF_FLT_SG_CONTROL_ONLY | OPENWSGNF_FLT_SG_UNICAST_AUDIO)) == 0)
        return true;

    op_off = is_vlan ? 28u : 24u;
    if (len <= op_off)
        return true;

    /* Opcode 0 = stream.audio; non-zero = control/clock/sync */
    if (frame[op_off] != 0)
        return true;

    if (flags & OPENWSGNF_FLT_SG_CONTROL_ONLY)
        return false;

    /* OPENWSGNF_FLT_SG_UNICAST_AUDIO */
    return ether_addr_equal(frame, ctx->fast_local_mac);
}

/*
 * Enqueue a validated SoundGrid frame into the lock-free Fast Path RX ring.
 * Returns true if enqueued or intentionally sub-filtered (caller consumes skb).
 */
static void fast_enqueue_sg_skb(struct openwsgnf_ctx *ctx,
                                struct sk_buff *skb,
                                bool is_vlan,
                                bool hw_vlan_stripped)
{
    struct openwsgnf_fast_meta *meta = ctx->fast_meta;
    unsigned long irq_flags;
    u32 head, tail, free_slots, slot_idx, max_data, frame_len;
    int mac_hdr_len;
    u8 *slot_base;
    struct openwsgnf_frame_slot_hdr *hdr;
    u8 *dst;
    bool wake = false;

    if (!meta || !ctx->fast_rx_ring)
        return;

    mac_hdr_len = (int)(skb->data - skb_mac_header(skb));
    if (mac_hdr_len < ETH_HLEN)
        return;

    max_data = meta->slot_size - OPENWSGNF_FAST_SLOT_HDR_LEN;
    frame_len = (u32)mac_hdr_len + skb->len + (hw_vlan_stripped ? VLAN_HLEN : 0u);
    if (frame_len < ETH_HLEN || frame_len > max_data) {
        spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
        meta->stats.rx_filtered_drops++;
        spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
        return;
    }

    spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);

    head = meta->rx_head;
    tail = smp_load_acquire(&meta->rx_tail);
    free_slots = meta->rx_entries - (head - tail);
    if (free_slots == 0) {
        meta->stats.rx_ring_full_drops++;
        spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
        return;
    }

    slot_idx = head & meta->rx_mask;
    slot_base = (u8 *)ctx->fast_rx_ring + ((size_t)slot_idx * meta->slot_size);
    hdr = (struct openwsgnf_frame_slot_hdr *)slot_base;
    dst = slot_base + OPENWSGNF_FAST_SLOT_HDR_LEN;

    if (hw_vlan_stripped) {
        /* Reconstruct canonical 802.1Q Ethernet II wire header */
        const struct ethhdr *eth = eth_hdr(skb);
        u16 tci = skb_vlan_tag_get(skb);

        memcpy(dst, eth->h_dest, ETH_ALEN);
        memcpy(dst + 6, eth->h_source, ETH_ALEN);
        put_unaligned_be16(WSGNF_ETHERTYPE_VLAN_HOST, dst + 12);
        put_unaligned_be16(tci, dst + 14);
        put_unaligned_be16(WSGNF_ETHERTYPE_HOST, dst + 16);
        if (skb_copy_bits(skb, 0, dst + ETH_HLEN + VLAN_HLEN, skb->len) != 0) {
            meta->stats.rx_filtered_drops++;
            spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
            return;
        }
        hdr->flags = OPENWSGNF_SLOT_FLAG_VLAN_REBUILT;
    } else {
        if (skb_copy_bits(skb, -mac_hdr_len, dst, (int)frame_len) != 0) {
            meta->stats.rx_filtered_drops++;
            spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
            return;
        }
        hdr->flags = 0;
    }

    if (!fast_sg_subfilter_allow(ctx, dst, frame_len, is_vlan)) {
        meta->stats.rx_filtered_drops++;
        spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
        return;
    }

    hdr->len = frame_len;
    hdr->timestamp_ns = ktime_get_ns();
    hdr->reserved[0] = 0;
    hdr->reserved[1] = 0;

    smp_store_release(&meta->rx_head, head + 1u);
    meta->stats.rx_enqueued++;

    /*
     * Dekker store-load barrier paired with openwsgnf_fast_poll():
     * ensure rx_head publication is globally visible before checking NEED_WAKEUP.
     */
    smp_mb();
    if (READ_ONCE(meta->rx_flags) & OPENWSGNF_RING_NEED_WAKEUP) {
        WRITE_ONCE(meta->rx_flags, 0);
        meta->stats.poll_wakeups++;
        wake = true;
    }

    spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);

    if (wake)
        wake_up_interruptible(&ctx->fast_rx_wq);
}

static rx_handler_result_t openwsgnf_fast_rx_handler(struct sk_buff **pskb)
{
    struct sk_buff *skb = *pskb;
    struct openwsgnf_ctx *ctx = rcu_dereference(skb->dev->rx_handler_data);
    struct openwsgnf_fast_meta *meta;
    const struct ethhdr *eth;
    u16 proto, eff_proto;
    unsigned long irq_flags;

    if (unlikely(!ctx || !ctx->fast_enabled || !ctx->fast_meta))
        return RX_HANDLER_PASS;

    meta = ctx->fast_meta;
    eth = eth_hdr(skb);

    /* Case 1: HW-stripped 802.1Q VLAN carrying 0x8908 */
    if (skb_vlan_tag_present(skb) &&
        skb->vlan_proto == htons(WSGNF_ETHERTYPE_VLAN_HOST)) {
        u16 inner = ntohs(skb->protocol);

        if (inner == WSGNF_ETHERTYPE_HOST) {
            fast_enqueue_sg_skb(ctx, skb, true, true);
            consume_skb(skb);
            return RX_HANDLER_CONSUMED;
        }
        eff_proto = inner;
    } else {
        proto = ntohs(eth->h_proto);
        if (proto == WSGNF_ETHERTYPE_HOST) {
            /* Case 2: Bare 0x8908 */
            fast_enqueue_sg_skb(ctx, skb, false, false);
            consume_skb(skb);
            return RX_HANDLER_CONSUMED;
        }
        if (proto == WSGNF_ETHERTYPE_VLAN_HOST) {
            /* Case 3: Inline 802.1Q VLAN */
            u8 vhdr[VLAN_HLEN];

            if (skb->len < VLAN_HLEN || skb_copy_bits(skb, 0, vhdr, VLAN_HLEN) != 0) {
                spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
                meta->stats.rx_noise_dropped++;
                spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
                kfree_skb(skb);
                return RX_HANDLER_CONSUMED;
            }
            eff_proto = get_unaligned_be16(vhdr + 2);
            if (eff_proto == WSGNF_ETHERTYPE_HOST) {
                fast_enqueue_sg_skb(ctx, skb, true, false);
                consume_skb(skb);
                return RX_HANDLER_CONSUMED;
            }
        } else {
            eff_proto = proto;
        }
    }

    /* Non-SoundGrid frames: local unicast IPv4/ARP/IPv6 ALWAYS RX_HANDLER_PASS */
    if (ether_addr_equal(eth->h_dest, ctx->fast_local_mac) &&
        (eff_proto == WSGNF_ETHERTYPE_IPV4_HOST ||
         eff_proto == WSGNF_ETHERTYPE_ARP_HOST ||
         eff_proto == WSGNF_ETHERTYPE_IPV6_HOST)) {
        spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
        meta->stats.rx_unicast_ip_arp_pass++;
        spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
        return RX_HANDLER_PASS;
    }

    if (ctx->fast_cfg.filter_flags & OPENWSGNF_FLT_DROP_MIXED_NOISE) {
        if ((ctx->fast_cfg.filter_flags & OPENWSGNF_FLT_PASS_BCAST_ARP) &&
            eff_proto == WSGNF_ETHERTYPE_ARP_HOST &&
            is_broadcast_ether_addr(eth->h_dest)) {
            spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
            meta->stats.rx_other_passed++;
            spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
            return RX_HANDLER_PASS;
        }
        spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
        meta->stats.rx_noise_dropped++;
        spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
        kfree_skb(skb);
        return RX_HANDLER_CONSUMED;
    }

    spin_lock_irqsave(&ctx->fast_rx_lock, irq_flags);
    meta->stats.rx_other_passed++;
    spin_unlock_irqrestore(&ctx->fast_rx_lock, irq_flags);
    return RX_HANDLER_PASS;
}

/*
 * Fallback dev_add_pack handler (used when rx_handler is unavailable or forced).
 * Registered per-device with ETH_P_ALL so it runs BEFORE Linux strips 802.1Q tags
 * (preserving both VID=0 802.1p 0xe000 and non-zero VID 0x8100+0x8908 frames intact).
 */
static int openwsgnf_fast_pt_func(struct sk_buff *skb,
                                  struct net_device *dev,
                                  struct packet_type *pt,
                                  struct net_device *orig_dev)
{
    struct openwsgnf_ctx *ctx = container_of(pt, struct openwsgnf_ctx, fast_pt);

    if (skb->pkt_type != PACKET_OUTGOING && ctx->fast_enabled) {
        const struct ethhdr *eth = eth_hdr(skb);

        if (skb_vlan_tag_present(skb) &&
            skb->vlan_proto == htons(WSGNF_ETHERTYPE_VLAN_HOST) &&
            skb->protocol == htons(WSGNF_ETHERTYPE_HOST)) {
            fast_enqueue_sg_skb(ctx, skb, true, true);
        } else if (eth->h_proto == htons(WSGNF_ETHERTYPE_HOST)) {
            fast_enqueue_sg_skb(ctx, skb, false, false);
        } else if (eth->h_proto == htons(WSGNF_ETHERTYPE_VLAN_HOST) &&
                   skb->len >= VLAN_HLEN) {
            u8 vhdr[VLAN_HLEN];

            if (skb_copy_bits(skb, 0, vhdr, VLAN_HLEN) == 0 &&
                get_unaligned_be16(vhdr + 2) == WSGNF_ETHERTYPE_HOST) {
                fast_enqueue_sg_skb(ctx, skb, true, false);
            }
        }
    }
    consume_skb(skb);
    return NET_RX_SUCCESS;
}

static void fast_free_rings_locked(struct openwsgnf_ctx *ctx)
{
    if (ctx->fast_rx_ring) {
        vfree(ctx->fast_rx_ring);
        ctx->fast_rx_ring = NULL;
        ctx->fast_rx_bytes = 0;
    }
    if (ctx->fast_tx_ring) {
        vfree(ctx->fast_tx_ring);
        ctx->fast_tx_ring = NULL;
        ctx->fast_tx_bytes = 0;
    }
    if (ctx->fast_meta) {
        free_pages_exact(ctx->fast_meta, OPENWSGNF_FAST_META_SIZE);
        ctx->fast_meta = NULL;
    }
    ctx->fast_configured = false;
}

int openwsgnf_fast_set_config_locked(struct openwsgnf_ctx *ctx,
                                     const struct openwsgnf_fast_config *in_cfg)
{
    struct openwsgnf_fast_config cfg = *in_cfg;
    size_t rx_bytes, tx_bytes;

    if (ctx->fast_enabled || ctx->legacy_enable_refcnt > 0)
        return -EBUSY;

    if (cfg.rx_entries == 0)
        cfg.rx_entries = OPENWSGNF_FAST_DEFAULT_RX;
    if (cfg.tx_entries == 0)
        cfg.tx_entries = OPENWSGNF_FAST_DEFAULT_TX;
    if (cfg.slot_size == 0)
        cfg.slot_size = OPENWSGNF_FAST_DEFAULT_SLOT;

    if (cfg.rx_entries < OPENWSGNF_FAST_MIN_RING ||
        cfg.rx_entries > OPENWSGNF_FAST_MAX_RING ||
        !is_power_of_2(cfg.rx_entries))
        return -EINVAL;
    if (cfg.tx_entries < OPENWSGNF_FAST_MIN_RING ||
        cfg.tx_entries > OPENWSGNF_FAST_MAX_RING ||
        !is_power_of_2(cfg.tx_entries))
        return -EINVAL;
    if (cfg.slot_size != 2048u && cfg.slot_size != 4096u)
        return -EINVAL;
    if (cfg.hook_preference > OPENWSGNF_HOOK_PACKET_TYPE)
        return -EINVAL;

    fast_free_rings_locked(ctx);

    rx_bytes = (size_t)cfg.rx_entries * cfg.slot_size;
    tx_bytes = (size_t)cfg.tx_entries * cfg.slot_size;

    ctx->fast_meta = alloc_pages_exact(OPENWSGNF_FAST_META_SIZE, GFP_KERNEL | __GFP_ZERO);
    if (!ctx->fast_meta)
        return -ENOMEM;

    ctx->fast_rx_ring = vzalloc(rx_bytes);
    if (!ctx->fast_rx_ring) {
        fast_free_rings_locked(ctx);
        return -ENOMEM;
    }

    ctx->fast_tx_ring = vzalloc(tx_bytes);
    if (!ctx->fast_tx_ring) {
        fast_free_rings_locked(ctx);
        return -ENOMEM;
    }

    ctx->fast_rx_bytes = rx_bytes;
    ctx->fast_tx_bytes = tx_bytes;
    ctx->fast_cfg = cfg;
    if (!is_zero_ether_addr(cfg.local_mac))
        ether_addr_copy(ctx->fast_local_mac, cfg.local_mac);
    else if (ctx->dev)
        ether_addr_copy(ctx->fast_local_mac, ctx->dev->dev_addr);
    else
        eth_zero_addr(ctx->fast_local_mac);

    ctx->fast_meta->magic = OPENWSGNF_ABI_MAGIC;
    ctx->fast_meta->version = OPENWSGNF_ABI_VERSION;
    ctx->fast_meta->rx_entries = cfg.rx_entries;
    ctx->fast_meta->rx_mask = cfg.rx_entries - 1u;
    ctx->fast_meta->tx_entries = cfg.tx_entries;
    ctx->fast_meta->tx_mask = cfg.tx_entries - 1u;
    ctx->fast_meta->slot_size = cfg.slot_size;
    ctx->fast_meta->active_hook = OPENWSGNF_ACTIVE_HOOK_NONE;

    ctx->fast_configured = true;
    return 0;
}

int openwsgnf_fast_enable_locked(struct openwsgnf_ctx *ctx)
{
    int rc;

    if (!ctx->dev)
        return -ENODEV;
    if (!ctx->fast_configured || !ctx->fast_meta)
        return -EINVAL;
    if (ctx->legacy_enable_refcnt > 0)
        return -EBUSY;
    if (ctx->fast_enabled)
        return 0;

    rc = openwsgnf_ensure_skb_pool(ctx);
    if (rc)
        return rc;

    if (is_zero_ether_addr(ctx->fast_local_mac))
        ether_addr_copy(ctx->fast_local_mac, ctx->dev->dev_addr);

    /* Reset ring cursors before attaching hook */
    ctx->fast_meta->rx_head = 0;
    ctx->fast_meta->rx_tail = 0;
    ctx->fast_meta->rx_flags = 0;
    ctx->fast_meta->tx_head = 0;
    ctx->fast_meta->tx_tail = 0;
    memset(&ctx->fast_meta->stats, 0, sizeof(ctx->fast_meta->stats));

    ctx->fast_enabled = true;
    smp_wmb();

    if (ctx->fast_cfg.hook_preference != OPENWSGNF_HOOK_PACKET_TYPE) {
        rtnl_lock();
        rc = netdev_rx_handler_register(ctx->dev, openwsgnf_fast_rx_handler, ctx);
        rtnl_unlock();
        if (rc == 0) {
            ctx->fast_active_hook = OPENWSGNF_ACTIVE_HOOK_RX_HANDLER;
            ctx->fast_meta->active_hook = OPENWSGNF_ACTIVE_HOOK_RX_HANDLER;
            return 0;
        }
        if (ctx->fast_cfg.hook_preference == OPENWSGNF_HOOK_RX_HANDLER) {
            ctx->fast_enabled = false;
            return rc;
        }
    }

    /* Fallback (or explicit PACKET_TYPE): per-device ETH_P_ALL tap before VLAN untag */
    memset(&ctx->fast_pt, 0, sizeof(ctx->fast_pt));
    ctx->fast_pt.type = htons(ETH_P_ALL);
    ctx->fast_pt.dev = ctx->dev;
    ctx->fast_pt.func = openwsgnf_fast_pt_func;
    dev_add_pack(&ctx->fast_pt);

    ctx->fast_active_hook = OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE;
    ctx->fast_meta->active_hook = OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE;
    return 0;
}

int openwsgnf_fast_disable_locked(struct openwsgnf_ctx *ctx)
{
    if (!ctx->fast_enabled)
        return 0;

    ctx->fast_enabled = false;
    smp_mb();

    if (ctx->fast_active_hook == OPENWSGNF_ACTIVE_HOOK_RX_HANDLER && ctx->dev) {
        rtnl_lock();
        netdev_rx_handler_unregister(ctx->dev);
        rtnl_unlock();
    } else if (ctx->fast_active_hook == OPENWSGNF_ACTIVE_HOOK_PACKET_TYPE) {
        dev_remove_pack(&ctx->fast_pt);
    }

    ctx->fast_active_hook = OPENWSGNF_ACTIVE_HOOK_NONE;
    if (ctx->fast_meta)
        ctx->fast_meta->active_hook = OPENWSGNF_ACTIVE_HOOK_NONE;
    wake_up_interruptible(&ctx->fast_rx_wq);
    return 0;
}

void openwsgnf_fast_cleanup_locked(struct openwsgnf_ctx *ctx)
{
    openwsgnf_fast_disable_locked(ctx);
    fast_free_rings_locked(ctx);
}

long openwsgnf_fast_tx_kick(struct openwsgnf_ctx *ctx)
{
    struct openwsgnf_fast_meta *meta = ctx->fast_meta;
    struct net_device *dev = ctx->dev;
    u32 head, tail, sent = 0, max_data;

    if (!ctx->fast_enabled || !meta || !ctx->fast_tx_ring || !dev)
        return -EINVAL;

    meta->stats.tx_kicks++;
    max_data = meta->slot_size - OPENWSGNF_FAST_SLOT_HDR_LEN;
    tail = meta->tx_tail;
    head = smp_load_acquire(&meta->tx_head);

    while (tail != head && sent < OPENWSGNF_TX_BATCH_MAX) {
        u32 slot_idx = tail & meta->tx_mask;
        const u8 *slot_base = (const u8 *)ctx->fast_tx_ring + ((size_t)slot_idx * meta->slot_size);
        const struct openwsgnf_frame_slot_hdr *hdr =
            (const struct openwsgnf_frame_slot_hdr *)slot_base;
        const u8 *src = slot_base + OPENWSGNF_FAST_SLOT_HDR_LEN;
        u32 len = READ_ONCE(hdr->len);
        struct sk_buff *skb;
        u8 *dst;
        int xmit_rc;

        if (len < ETH_HLEN || len > max_data || len > WSGNF_SKB_ALLOC_LEN) {
            meta->stats.tx_invalid_drops++;
            tail++;
            continue;
        }

        skb = openwsgnf_take_tx_skb(ctx);
        if (!skb) {
            meta->stats.tx_busy_drops++;
            break;
        }

        dst = skb_put(skb, max_t(u32, len, ETH_ZLEN));
        memcpy(dst, src, len);
        if (len < ETH_ZLEN)
            memset(dst + len, 0, ETH_ZLEN - len);

        skb->dev = dev;
        skb->protocol = ((const struct ethhdr *)dst)->h_proto;
        skb_reset_mac_header(skb);
        skb_set_network_header(skb, ETH_HLEN);
        skb->priority = 15;
        skb_get(skb);

        xmit_rc = dev_queue_xmit(skb);
        if (xmit_rc == NET_XMIT_SUCCESS)
            meta->stats.tx_sent++;
        else
            meta->stats.tx_queue_failed++;

        tail++;
        sent++;
    }

    smp_store_release(&meta->tx_tail, tail);

    if (sent > 0 && dev->num_tx_queues > 0)
        netif_tx_wake_queue(netdev_get_tx_queue(dev, 0));

    return (long)sent;
}

__poll_t openwsgnf_fast_poll(struct file *filp, poll_table *wait)
{
    struct openwsgnf_ctx *ctx = filp->private_data;
    struct openwsgnf_fast_meta *meta;
    __poll_t mask = 0;

    /* Do not interfere with Legacy V17.3 mode */
    if (!ctx || !ctx->fast_enabled || !ctx->fast_meta)
        return 0;

    meta = ctx->fast_meta;
    poll_wait(filp, &ctx->fast_rx_wq, wait);

    /* Announce NEED_WAKEUP before re-checking ring occupancy (Dekker barrier) */
    WRITE_ONCE(meta->rx_flags, OPENWSGNF_RING_NEED_WAKEUP);
    smp_mb();

    if (smp_load_acquire(&meta->rx_head) != READ_ONCE(meta->rx_tail)) {
        WRITE_ONCE(meta->rx_flags, 0);
        mask |= EPOLLIN | EPOLLRDNORM;
    }

    if ((READ_ONCE(meta->tx_head) - smp_load_acquire(&meta->tx_tail)) < meta->tx_entries)
        mask |= EPOLLOUT | EPOLLWRNORM;

    return mask;
}
