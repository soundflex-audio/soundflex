// SPDX-License-Identifier: GPL-2.0-only
/*
 * Legacy Waves SoundGrid V17.3.52.137 ABI implementation for openwsgnf.ko.
 *
 * Byte-for-byte compatible with /dev/wsgnf shared page (0x1EC00), 64 MiB vmalloc
 * sample buffer, rx_queue SPSC, shellinfo 4-slot ring, cfg_lock/switch_ts dual
 * config switching, and 512-skb TX pool, while fixing original refcnt underflow,
 * skb_pool leak, and TX slot bounds-checking bugs.
 */

#include "openwsgnf_internal.h"

#ifdef CONFIG_X86
#include <asm/msr.h>
static inline u64 openwsgnf_read_tsc(void)
{
    return rdtsc();
}
#else
static inline u64 openwsgnf_read_tsc(void)
{
    return ktime_get_ns();
}
#endif

static inline u64 full_arrival_mask(u32 num_rx_bundles)
{
    if (num_rx_bundles == 0)
        return 0;
    if (num_rx_bundles >= 64)
        return ~0ULL;
    return ~0ULL >> (64u - num_rx_bundles);
}

static inline bool cfg_trylock(struct wsgnf_shared *shared)
{
    return cmpxchg(&shared->cfg_lock, 0u, 1u) == 0u;
}

static inline void cfg_unlock(struct wsgnf_shared *shared)
{
    smp_store_release(&shared->cfg_lock, 0u);
}

static inline void openwsgnf_legacy_reset_staging_locked(struct openwsgnf_ctx *ctx)
{
    ctx->legacy_staging_head = 0;
    ctx->legacy_staging_tail = 0;
}

static void openwsgnf_legacy_pump_rx_locked(struct openwsgnf_ctx *ctx, u32 max_inflight)
{
    struct wsgnf_shared *shared = ctx->shared;
    u8 head, tail, inflight;

    if (!shared || ctx->legacy_staging_head == ctx->legacy_staging_tail)
        return;

    head = shared->rx_queue_head;
    tail = READ_ONCE(shared->rx_queue_tail);
    inflight = (u8)(head - tail);

    while (ctx->legacy_staging_head != ctx->legacy_staging_tail &&
           inflight < max_inflight) {
        u8 free_space = (u8)(tail - head + WSGNF_RX_QUEUE_SIZE);
        u8 slot;

        if (free_space == 0) {
            shared->stats.rx_queue_full++;
            break;
        }
        slot = ctx->legacy_staging[ctx->legacy_staging_tail &
                                   (OPENWSGNF_LEGACY_STAGING_SIZE - 1u)];
        ctx->legacy_staging_tail++;
        shared->rx_queue[head & (WSGNF_RX_QUEUE_SIZE - 1u)] = slot;
        head++;
        inflight++;
    }
    smp_store_release(&shared->rx_queue_head, head);
}

void openwsgnf_legacy_clear_shared(struct wsgnf_shared *shared)
{
    u32 i;

    if (!shared)
        return;

    /* Zero configs[0..1] and control header (0x00040..0x1C9FF) */
    memset((u8 *)shared + 0x00040, 0, 0x1CA00 - 0x00040);

    for (i = 0; i < WSGNF_MAX_BUNDLES; i++) {
        shared->configs[0].bundle_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[1].bundle_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[0].bundle_oos_expected_ts[i] = WSGNF_TS_UNINIT;
        shared->configs[1].bundle_oos_expected_ts[i] = WSGNF_TS_UNINIT;
    }

    shared->working_buff_idx = 0;
    shared->working_timestamp = WSGNF_TS_UNINIT;
    shared->switch_ts = WSGNF_SWITCH_IDLE;

    /* Zero rx_queue, shellinfo_write_idx, head/tail, and stats (0x1EAC0..0x1EBFF) */
    memset((u8 *)shared + 0x1EAC0, 0, 0x1EC00 - 0x1EAC0);
}

int openwsgnf_legacy_ensure_sample_buf(struct openwsgnf_ctx *ctx)
{
    if (ctx->sample_vmalloc)
        return 0;
    ctx->sample_vmalloc = vzalloc(WSGNF_SAMPLE_BUF_SIZE);
    if (!ctx->sample_vmalloc)
        return -ENOMEM;
    return 0;
}

static inline void zero_bundle_slot(void *sample_vmalloc,
                                    const struct wsgnf_bundle *b,
                                    u32 slot_ts,
                                    u32 clear_samples)
{
    u32 c;
    u32 nch = min_t(u32, b->num_channels, WSGNF_MAX_BUNDLE_CHANNELS);
    u32 start = slot_ts & WSGNF_SAMPLE_INDEX_MASK;

    if (!sample_vmalloc || clear_samples == 0)
        return;

    for (c = 0; c < nch; c++) {
        s32 ch = b->channel_map[c];
        u32 first, rem;
        u8 *ch_base;

        if (ch < 0 || ch >= (s32)WSGNF_MAX_CHANNELS)
            continue;
        ch_base = (u8 *)sample_vmalloc + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        first = min_t(u32, clear_samples, WSGNF_CHANNEL_SAMPLES - start);
        memset(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES), 0,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        rem = clear_samples - first;
        if (rem > 0)
            memset(ch_base, 0, (size_t)rem * WSGNF_SAMPLE_BYTES);
    }
}

static inline void clear_deferred_channels(void *sample_vmalloc,
                                           struct wsgnf_config *cfg,
                                           u32 slot_ts,
                                           u32 clear_samples)
{
    u32 slot_flag_idx;
    s32 i, n;
    u32 start;

    if (cfg->clear_pending_count == 0 || !sample_vmalloc)
        return;

    slot_flag_idx = (slot_ts & WSGNF_SAMPLE_INDEX_MASK) >> (cfg->ts_shift & 0x1Fu);
    if (slot_flag_idx >= WSGNF_CLEAR_SLOT_FLAGS_LEN)
        return;
    if (!cfg->clear_slot_flags[slot_flag_idx])
        return;

    n = cfg->clear_num_channels;
    if (n > (s32)WSGNF_MAX_CHANNELS)
        n = (s32)WSGNF_MAX_CHANNELS;
    start = slot_ts & WSGNF_SAMPLE_INDEX_MASK;

    for (i = 0; i < n; i++) {
        s32 ch = cfg->clear_channel_list[i];
        u32 first, rem;
        u8 *ch_base;

        if (ch < 0 || ch >= (s32)WSGNF_MAX_CHANNELS)
            continue;
        ch_base = (u8 *)sample_vmalloc + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        first = min_t(u32, clear_samples, WSGNF_CHANNEL_SAMPLES - start);
        memset(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES), 0,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        rem = clear_samples - first;
        if (rem > 0)
            memset(ch_base, 0, (size_t)rem * WSGNF_SAMPLE_BYTES);
    }

    cfg->clear_slot_flags[slot_flag_idx] = 0;
    cfg->clear_pending_count--;
}

static void copy_rx_samples(void *sample_vmalloc,
                            const struct wsgnf_bundle *b,
                            u32 write_ts,
                            u32 pkt_block_size,
                            const u8 *payload,
                            size_t payload_len)
{
    u32 c;
    u32 nch = min_t(u32, b->num_channels, WSGNF_MAX_BUNDLE_CHANNELS);
    size_t ch_bytes = (size_t)pkt_block_size * WSGNF_SAMPLE_BYTES;
    u32 start = write_ts & WSGNF_SAMPLE_INDEX_MASK;

    if (!sample_vmalloc || ch_bytes == 0)
        return;

    for (c = 0; c < nch; c++) {
        s32 ch = b->channel_map[c];
        size_t src_off = (size_t)c * ch_bytes;
        u8 *ch_base;
        u32 first, rem;

        if (src_off + ch_bytes > payload_len)
            break;
        if (ch < 0 || ch >= (s32)WSGNF_MAX_CHANNELS)
            continue;

        ch_base = (u8 *)sample_vmalloc + ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
        first = min_t(u32, pkt_block_size, WSGNF_CHANNEL_SAMPLES - start);
        memcpy(ch_base + ((size_t)start * WSGNF_SAMPLE_BYTES),
               payload + src_off,
               (size_t)first * WSGNF_SAMPLE_BYTES);
        rem = pkt_block_size - first;
        if (rem > 0) {
            memcpy(ch_base,
                   payload + src_off + ((size_t)first * WSGNF_SAMPLE_BYTES),
                   (size_t)rem * WSGNF_SAMPLE_BYTES);
        }
    }
}

/*
 * Legacy rx_driver return codes (exact V17.3 semantics):
 *   0 = accepted, waiting for remaining bundles / next sync slot
 *   1 = 1..2 slots ready in rx_ready_start_idx / rx_ready_count
 *   2 = dropped (caller increments stats.rx_filter_drop)
 */
static int legacy_rx_driver(struct openwsgnf_ctx *ctx, const u8 *data, size_t data_len)
{
    struct wsgnf_shared *shared = ctx->shared;
    struct wsgnf_config *cfg;
    struct wsgnf_bundle *bundle;
    u32 active_idx, use_idx;
    u32 pkt_conf_id, pkt_ts;
    u16 pkt_block_size, bundle_handle;
    u64 now_tsc;
    bool locked_cfg = false;
    bool is_alt_cfg = false;
    bool is_soe;
    u32 ts_shift, min_bs, sync_bs;
    u32 write_ts, slots_span;
    u32 s, slot, working_ts, working_slot;
    u64 full_mask;
    int ret = 0;

    if (data_len < WSGNF_AUDIO_HDR_SIZE || !shared)
        return 2;

    now_tsc = openwsgnf_read_tsc();

    pkt_conf_id = get_unaligned_le32(data + 0x0E);
    pkt_ts = get_unaligned_le32(data + 0x1A);
    pkt_block_size = get_unaligned_le16(data + 0x1E);
    bundle_handle = get_unaligned_le16(data + 0x20);

    if (bundle_handle >= WSGNF_MAX_BUNDLES || pkt_block_size == 0)
        return 2;

    active_idx = READ_ONCE(shared->active_cfg_idx) & 1u;
    use_idx = active_idx;
    cfg = &shared->configs[active_idx];

    /* Handle dual-config slot switch when packet conf_id != active conf_id */
    if (pkt_conf_id != READ_ONCE(cfg->conf_id)) {
        u32 alt_idx = active_idx ^ 1u;
        struct wsgnf_config *alt = &shared->configs[alt_idx];
        u32 sw_ts;

        if (!cfg_trylock(shared))
            return 2;
        locked_cfg = true;

        /* Re-check after acquiring cfg_lock */
        active_idx = READ_ONCE(shared->active_cfg_idx) & 1u;
        cfg = &shared->configs[active_idx];
        alt_idx = active_idx ^ 1u;
        alt = &shared->configs[alt_idx];

        if (pkt_conf_id != cfg->conf_id) {
            sw_ts = READ_ONCE(shared->switch_ts);
            if (alt->conf_id != pkt_conf_id || sw_ts == WSGNF_SWITCH_IDLE ||
                sw_ts == WSGNF_SWITCH_WAIT_SYNC) {
                ret = 2;
                goto out_unlock;
            }
            if (sw_ts != WSGNF_SWITCH_NOW) {
                if ((u32)(pkt_ts - sw_ts) > 0x7FFFFFFEu) {
                    ret = 2;
                    goto out_unlock;
                }
            }
            use_idx = alt_idx;
            cfg = alt;
            is_alt_cfg = true;
        }
    }

    if (cfg->actual_sample_rate != 0 && cfg->actual_sample_rate != cfg->sample_rate) {
        ret = 2;
        goto out_unlock;
    }

    bundle = &cfg->rx_bundles[bundle_handle];
    if ((bundle->flags & WSGNF_BUNDLE_FLAG_ACTIVE) == 0 ||
        bundle->block_size != pkt_block_size) {
        ret = 2;
        goto out_unlock;
    }

    ts_shift = cfg->ts_shift & 0x1Fu;
    min_bs = cfg->min_block_size ? cfg->min_block_size : 16u;
    sync_bs = cfg->syncable_min_block_size ? cfg->syncable_min_block_size : min_bs;
    is_soe = (bundle->flags & WSGNF_BUNDLE_FLAG_SOE_SYNC) != 0;

    /* Perform config switch once an alt-cfg SOE packet arrives at/after switch_ts */
    if (is_alt_cfg) {
        u32 sw_ts = READ_ONCE(shared->switch_ts);

        if (is_soe && (sw_ts == WSGNF_SWITCH_NOW || (u32)(pkt_ts - sw_ts) <= 0x7FFFFFFEu)) {
            u32 old_idx = active_idx;

            shared->switch_ts = WSGNF_SWITCH_IDLE;
            smp_store_release(&shared->active_cfg_idx, use_idx);
            shared->configs[old_idx].conf_id = 0;
            active_idx = use_idx;
            is_alt_cfg = false;
            /* Reset working timeline and discard pre-switch staged slots */
            openwsgnf_legacy_reset_staging_locked(ctx);
            shared->working_timestamp = pkt_ts;
            shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        }
    }

    if (shared->working_timestamp == WSGNF_TS_UNINIT) {
        shared->working_timestamp = pkt_ts;
        shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
    }

    working_ts = shared->working_timestamp;
    working_slot = shared->working_buff_idx & WSGNF_ARRIVAL_SLOT_MASK;

    /* OOS tracking */
    if (!is_alt_cfg) {
        u32 oos_exp = cfg->bundle_oos_expected_ts[bundle_handle];

        if (oos_exp != WSGNF_TS_UNINIT && oos_exp != pkt_ts)
            cfg->rx_bundle_stats[bundle_handle].oos_frames++;
        cfg->bundle_oos_expected_ts[bundle_handle] = pkt_ts + pkt_block_size;
    }

    /* SOE sync reorder / resync detection */
    if (is_soe && !is_alt_cfg) {
        u32 exp = cfg->bundle_expected_ts[bundle_handle];

        if (exp != WSGNF_TS_UNINIT && exp != pkt_ts) {
            u32 fwd = pkt_ts - working_ts;
            u32 bwd = working_ts - pkt_ts;

            if (bwd > bundle->latency)
                bwd = bundle->latency;

            if (fwd > 0 && fwd < 0x80000000u && bwd < fwd &&
                (u32)(pkt_ts - exp) < 0x80000000u &&
                (u32)(pkt_ts - exp) >= pkt_block_size) {
                /* Forward jump => resync */
                u32 missed = (u32)(pkt_ts - exp) / pkt_block_size;

                shared->stats.resync++;
                openwsgnf_legacy_reset_staging_locked(ctx);
                cfg->rx_bundle_stats[bundle_handle].missed_frames += missed;
                memset(cfg->arrival_bitmap, 0, sizeof(cfg->arrival_bitmap));
                shared->working_timestamp = pkt_ts;
                shared->working_buff_idx = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
                working_ts = shared->working_timestamp;
                working_slot = shared->working_buff_idx;
            } else {
                shared->stats.sync_reorder++;
                if (fwd != 0)
                    is_soe = false;
            }
        }
    }

    /* Arrival window & bounds check */
    write_ts = pkt_ts + bundle->latency;
    slots_span = pkt_block_size >> ts_shift;
    if (slots_span == 0)
        slots_span = 1;

    if ((s32)(write_ts - working_ts) < 0) {
        u32 behind = working_ts - write_ts;

        if (behind >= pkt_block_size) {
            ret = 2;
            goto out_unlock;
        }
    } else if (!is_soe && (u32)(write_ts - working_ts) > 64u * pkt_block_size) {
        ret = 2;
        goto out_unlock;
    }

    /* Copy audio samples into 64 MiB vmalloc matrix */
    copy_rx_samples(ctx->sample_vmalloc, bundle, write_ts, pkt_block_size,
                    data + WSGNF_AUDIO_HDR_SIZE, data_len - WSGNF_AUDIO_HDR_SIZE);

    /* Update arrival bitmap for every covered slot */
    for (s = 0; s < slots_span; s++) {
        slot = ((write_ts >> ts_shift) + s) & WSGNF_ARRIVAL_SLOT_MASK;
        cfg->arrival_bitmap[slot] |= (1ULL << bundle_handle);
    }
    cfg->bundle_expected_ts[bundle_handle] = pkt_ts + pkt_block_size;

    /* Populate rx_frame_info on SOE packet (deduplicated by timestamp) */
    if (is_soe) {
        u32 info_slot = (pkt_ts >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        struct wsgnf_frame_info *fi = &shared->rx_frame_info[info_slot];

        if (fi->timestamp != pkt_ts) {
            fi->buff_idx = info_slot;
            fi->sample_rate = cfg->sample_rate;
            fi->block_size = pkt_block_size;
            fi->min_latency = cfg->min_latency;
            fi->timestamp = pkt_ts;
            fi->zero_tx = 0;
            fi->rdtsc_ts = now_tsc;
        }
    }

    if (is_alt_cfg)
        goto out_unlock;

    /* Check slot completion: all bundles arrived OR SOE advanced to next sync timestamp */
    full_mask = full_arrival_mask(cfg->num_rx_bundles);
    if (full_mask != 0 && (cfg->arrival_bitmap[working_slot] & full_mask) == full_mask) {
        shared->stats.all_frame_arrived++;
        clear_deferred_channels(ctx->sample_vmalloc, cfg, working_ts, sync_bs);
        shared->rx_ready_start_idx = (u8)working_slot;
        shared->rx_ready_count = 1;
        cfg->arrival_bitmap[working_slot] = 0;
        shared->working_timestamp = working_ts + sync_bs;
        shared->working_buff_idx =
            (shared->working_timestamp >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        ret = 1;
    } else if (is_soe && (s32)(pkt_ts - (working_ts + sync_bs)) >= 0) {
        u64 arrived = cfg->arrival_bitmap[working_slot];
        u64 missing = full_mask & ~arrived;
        u32 b;

        shared->stats.new_sync_frame++;
        for (b = 0; b < cfg->num_rx_bundles && b < WSGNF_MAX_BUNDLES; b++) {
            if (missing & (1ULL << b)) {
                cfg->rx_bundle_stats[b].missed_frames++;
                zero_bundle_slot(ctx->sample_vmalloc, &cfg->rx_bundles[b],
                                 working_ts, sync_bs);
            }
        }
        clear_deferred_channels(ctx->sample_vmalloc, cfg, working_ts, sync_bs);
        shared->rx_ready_start_idx = (u8)working_slot;
        shared->rx_ready_count = 1;
        cfg->arrival_bitmap[working_slot] = 0;
        shared->working_timestamp = working_ts + sync_bs;
        shared->working_buff_idx =
            (shared->working_timestamp >> ts_shift) & WSGNF_ARRIVAL_SLOT_MASK;
        ret = 1;
    }

out_unlock:
    if (locked_cfg)
        cfg_unlock(shared);
    return ret;
}

static int openwsgnf_legacy_filter_func(struct sk_buff *skb,
                                        struct net_device *dev,
                                        struct packet_type *pt,
                                        struct net_device *orig_dev)
{
    struct openwsgnf_ctx *ctx = container_of(pt, struct openwsgnf_ctx, legacy_pt);
    struct wsgnf_shared *shared = ctx->shared;
    u64 magic;
    u32 opcode;

    if (!shared) {
        kfree_skb(skb);
        return NET_RX_DROP;
    }

    if (skb->pkt_type != PACKET_HOST) {
        shared->stats.rx_filter_drop++;
        kfree_skb(skb);
        return NET_RX_SUCCESS;
    }

    if (skb_shared(skb)) {
        struct sk_buff *nskb = skb_clone(skb, GFP_ATOMIC | __GFP_NOWARN);

        consume_skb(skb);
        if (!nskb) {
            shared->stats.rx_filter_drop++;
            return NET_RX_SUCCESS;
        }
        skb = nskb;
    }

    if (skb_is_nonlinear(skb) && skb_linearize(skb) != 0) {
        shared->stats.rx_filter_drop++;
        kfree_skb(skb);
        return NET_RX_SUCCESS;
    }

    if (skb->len < 12u) {
        shared->stats.rx_filter_drop++;
        kfree_skb(skb);
        return NET_RX_SUCCESS;
    }

    magic = get_unaligned_le64(skb->data);
    opcode = get_unaligned_le32(skb->data + 8);

    if (magic == WSGNF_AUDIO_MAGIC && opcode == WSGNF_AUDIO_OPCODE) {
        unsigned long flags;
        int rc;

        spin_lock_irqsave(&ctx->legacy_rx_lock, flags);
        shared->stats.audio_rx_frames++;
        rc = legacy_rx_driver(ctx, skb->data, skb->len);
        if (rc == 1) {
            u32 jitter_cap = min_t(u32, READ_ONCE(legacy_jitter_slots),
                                   OPENWSGNF_LEGACY_STAGING_SIZE);
            u8 start = shared->rx_ready_start_idx;
            u8 cnt = shared->rx_ready_count;
            u8 i;

            if (jitter_cap == 0) {
                u8 head = shared->rx_queue_head;
                u8 tail = READ_ONCE(shared->rx_queue_tail);

                if (ctx->legacy_staging_head != ctx->legacy_staging_tail)
                    openwsgnf_legacy_reset_staging_locked(ctx);

                for (i = 0; i < cnt; i++) {
                    u8 free_space = (u8)(tail - head + WSGNF_RX_QUEUE_SIZE);

                    if (free_space == 0) {
                        shared->stats.rx_queue_full++;
                        break;
                    }
                    shared->rx_queue[head & (WSGNF_RX_QUEUE_SIZE - 1u)] =
                        (u8)((start + i) & WSGNF_ARRIVAL_SLOT_MASK);
                    head++;
                }
                smp_store_release(&shared->rx_queue_head, head);
            } else {
                u32 max_in = clamp_t(u32, READ_ONCE(legacy_max_inflight), 1u, 2u);

                for (i = 0; i < cnt; i++) {
                    u32 depth = ctx->legacy_staging_head - ctx->legacy_staging_tail;

                    if (depth >= jitter_cap) {
                        ctx->legacy_staging_tail++;
                        ctx->legacy_staging_drop++;
                        depth--;
                    }
                    ctx->legacy_staging[ctx->legacy_staging_head &
                                        (OPENWSGNF_LEGACY_STAGING_SIZE - 1u)] =
                        (u8)((start + i) & WSGNF_ARRIVAL_SLOT_MASK);
                    ctx->legacy_staging_head++;
                    depth++;
                    if (depth > ctx->legacy_staging_max)
                        ctx->legacy_staging_max = depth;
                }
                openwsgnf_legacy_pump_rx_locked(ctx, max_in);
            }
        } else if (rc == 2) {
            shared->stats.rx_filter_drop++;
        } else if (READ_ONCE(legacy_jitter_slots) > 0 &&
                   ctx->legacy_staging_head != ctx->legacy_staging_tail) {
            u32 max_in = clamp_t(u32, READ_ONCE(legacy_max_inflight), 1u, 2u);

            openwsgnf_legacy_pump_rx_locked(ctx, max_in);
        }
        spin_unlock_irqrestore(&ctx->legacy_rx_lock, flags);
    } else if (magic == WSGNF_SHELLINFO_MAGIC && opcode == WSGNF_SHELLINFO_OPCODE &&
               skb->len >= 0x16u + WSGNF_SHELLINFO_ENTRY_SIZE) {
        unsigned long flags;
        u8 next_idx;

        spin_lock_irqsave(&ctx->legacy_rx_lock, flags);
        next_idx = (u8)((shared->shellinfo_write_idx + 1u) & (WSGNF_SHELLINFO_RING_SIZE - 1u));
        memcpy(shared->shellinfo_ring[next_idx].data,
               skb->data + 0x16u,
               WSGNF_SHELLINFO_ENTRY_SIZE);
        smp_wmb();
        __sync_fetch_and_add(&shared->shellinfo_write_idx, 1u);
        shared->stats.shellinfo_rx_frames++;
        spin_unlock_irqrestore(&ctx->legacy_rx_lock, flags);
    } else {
        shared->stats.rx_filter_drop++;
    }

    consume_skb(skb);
    return NET_RX_SUCCESS;
}

int openwsgnf_legacy_enable_locked(struct openwsgnf_ctx *ctx)
{
    int rc;

    if (!ctx->dev)
        return -ENODEV;
    if (ctx->fast_enabled)
        return -EBUSY;

    rc = openwsgnf_legacy_ensure_sample_buf(ctx);
    if (rc)
        return rc;
    rc = openwsgnf_ensure_skb_pool(ctx);
    if (rc)
        return rc;

    openwsgnf_legacy_clear_shared(ctx->shared);
    {
        unsigned long flags;

        spin_lock_irqsave(&ctx->legacy_rx_lock, flags);
        openwsgnf_legacy_reset_staging_locked(ctx);
        ctx->legacy_staging_max = 0;
        ctx->legacy_staging_drop = 0;
        spin_unlock_irqrestore(&ctx->legacy_rx_lock, flags);
    }

    if (ctx->legacy_enable_refcnt == 0) {
        memset(&ctx->legacy_pt, 0, sizeof(ctx->legacy_pt));
        ctx->legacy_pt.type = htons(WSGNF_ETHERTYPE_HOST);
        ctx->legacy_pt.dev = ctx->dev;
        ctx->legacy_pt.func = openwsgnf_legacy_filter_func;
        dev_add_pack(&ctx->legacy_pt);
    }
    ctx->legacy_enable_refcnt++;
    return 0;
}

int openwsgnf_legacy_disable_locked(struct openwsgnf_ctx *ctx, bool force_all)
{
    /* Fix original defect #2: never underflow legacy_enable_refcnt below 0 */
    if (ctx->legacy_enable_refcnt <= 0)
        return 0;

    if (force_all)
        ctx->legacy_enable_refcnt = 0;
    else
        ctx->legacy_enable_refcnt--;

    if (ctx->legacy_enable_refcnt == 0)
        dev_remove_pack(&ctx->legacy_pt);

    return 0;
}

int openwsgnf_legacy_tx_trigger(struct openwsgnf_ctx *ctx, u32 slot)
{
    struct wsgnf_shared *shared = ctx->shared;
    struct net_device *dev = ctx->dev;
    struct wsgnf_config *cfg;
    struct wsgnf_frame_info fi;
    u32 active_idx, tx_expected_sr, sync_bs, base_ts;
    u32 b, num_tx;
    bool mute, sr_err;

    /* Fix original defect #3: strict TX slot bounds check */
    if (slot >= WSGNF_NUM_ARRIVAL_SLOTS)
        return -EINVAL;
    if (!shared || !dev || !ctx->sample_vmalloc)
        return -ENODEV;

    active_idx = smp_load_acquire(&shared->active_cfg_idx) & 1u;
    cfg = &shared->configs[active_idx];
    fi = shared->tx_frame_info[slot];

    tx_expected_sr = READ_ONCE(shared->tx_expected_sr);
    sr_err = (tx_expected_sr == 0) || (cfg->sample_rate != tx_expected_sr);
    mute = (fi.zero_tx != 0) || sr_err;

    sync_bs = cfg->syncable_min_block_size ? cfg->syncable_min_block_size : 16u;
    base_ts = fi.timestamp + sync_bs;

    num_tx = min_t(u32, cfg->num_tx_bundles, WSGNF_MAX_BUNDLES);
    for (b = 0; b < num_tx; b++) {
        const struct wsgnf_bundle *tb = &cfg->tx_bundles[b];
        u32 tx_bs = tb->block_size;
        u32 nch = min_t(u32, tb->num_channels, WSGNF_MAX_BUNDLE_CHANNELS);
        size_t payload_bytes, total_bytes;
        struct sk_buff *skb;
        u8 *p;
        u32 pkt_ts;
        int xmit_rc;

        if ((tb->flags & WSGNF_BUNDLE_FLAG_ACTIVE) == 0 || tx_bs == 0)
            continue;
        if (((tx_bs - 1u) & base_ts) != 0)
            continue;

        payload_bytes = (size_t)tx_bs * (size_t)nch * WSGNF_SAMPLE_BYTES;
        total_bytes = WSGNF_TX_HEADER_SIZE + payload_bytes;
        if (total_bytes > WSGNF_SKB_ALLOC_LEN)
            continue;

        skb = openwsgnf_take_tx_skb(ctx);
        if (!skb) {
            shared->stats.tx_busy_drop++;
            continue;
        }

        /* Minimum Ethernet frame without FCS is 60 bytes */
        p = skb_put(skb, max_t(size_t, total_bytes, ETH_ZLEN));
        memcpy(p, cfg->tx_headers[b], WSGNF_TX_HEADER_SIZE);
        pkt_ts = base_ts - tx_bs;
        put_unaligned_le32(pkt_ts, p + 40);

        if (mute) {
            shared->stats.tx_zero++;
            if (fi.zero_tx == 0 && sr_err)
                shared->stats.tx_sr_err++;
            memset(p + WSGNF_TX_HEADER_SIZE, 0,
                   max_t(size_t, total_bytes, ETH_ZLEN) - WSGNF_TX_HEADER_SIZE);
        } else {
            u32 c;
            size_t ch_bytes = (size_t)tx_bs * WSGNF_SAMPLE_BYTES;
            u32 read_off = pkt_ts & WSGNF_SAMPLE_INDEX_MASK;

            for (c = 0; c < nch; c++) {
                s32 ch = tb->channel_map[c];
                u8 *dst = p + WSGNF_TX_HEADER_SIZE + ((size_t)c * ch_bytes);

                if (ch < 0 || ch >= (s32)WSGNF_MAX_CHANNELS) {
                    memset(dst, 0, ch_bytes);
                } else {
                    const u8 *ch_base = (const u8 *)ctx->sample_vmalloc +
                                        ((size_t)ch << WSGNF_CHANNEL_SHIFT_BYTES);
                    u32 first = min_t(u32, tx_bs, WSGNF_CHANNEL_SAMPLES - read_off);
                    u32 rem = tx_bs - first;

                    memcpy(dst, ch_base + ((size_t)read_off * WSGNF_SAMPLE_BYTES),
                           (size_t)first * WSGNF_SAMPLE_BYTES);
                    if (rem > 0) {
                        memcpy(dst + ((size_t)first * WSGNF_SAMPLE_BYTES),
                               ch_base,
                               (size_t)rem * WSGNF_SAMPLE_BYTES);
                    }
                }
            }
            if (total_bytes < ETH_ZLEN)
                memset(p + total_bytes, 0, ETH_ZLEN - total_bytes);
        }

        skb->dev = dev;
        skb->protocol = htons(WSGNF_ETHERTYPE_HOST);
        skb_reset_mac_header(skb);
        skb_set_network_header(skb, ETH_HLEN);
        skb->priority = 15;
        skb_get(skb);

        xmit_rc = dev_queue_xmit(skb);
        if (xmit_rc == NET_XMIT_SUCCESS)
            shared->stats.audio_tx_frames++;
        else
            shared->stats.tx_queue_failed++;
    }

    if (dev->num_tx_queues > 0)
        netif_tx_wake_queue(netdev_get_tx_queue(dev, 0));

    if (READ_ONCE(legacy_jitter_slots) > 0) {
        unsigned long flags;
        u32 max_in = clamp_t(u32, READ_ONCE(legacy_max_inflight), 1u, 2u);

        spin_lock_irqsave(&ctx->legacy_rx_lock, flags);
        openwsgnf_legacy_pump_rx_locked(ctx, max_in);
        spin_unlock_irqrestore(&ctx->legacy_rx_lock, flags);
    }

    return 0;
}
