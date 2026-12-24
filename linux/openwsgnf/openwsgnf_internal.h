/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef OPENWSGNF_INTERNAL_H
#define OPENWSGNF_INTERNAL_H

#include <linux/etherdevice.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/rtnetlink.h>
#include <linux/rwsem.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>

#include "openwsgnf_uapi.h"

/* Extra TX headroom reserved in pooled sk_buffs so drivers like virtio_net never reallocate. */
#define OPENWSGNF_TX_HEADROOM (NET_SKB_PAD + 64u)
#define OPENWSGNF_SKB_TOTAL_ALLOC (WSGNF_SKB_ALLOC_LEN + OPENWSGNF_TX_HEADROOM + 16u)

/* Max staging slots for Legacy RX lockstep buffering (strictly <= half of 128-slot matrix). */
#define OPENWSGNF_LEGACY_STAGING_SIZE 64u

struct openwsgnf_net;

struct openwsgnf_ctx {
    struct list_head list_node;
    struct openwsgnf_net *net_priv;
    struct net *net;
    struct mutex lock;
    struct rw_semaphore tx_rwsem;

    struct net_device *dev;
    struct sk_buff *skb_pool[WSGNF_SKB_POOL_SIZE];
    u32 skb_pool_cursor;

    /* Legacy V17.3 state */
    struct wsgnf_shared *shared;
    void *sample_vmalloc;
    struct packet_type legacy_pt;
    int legacy_enable_refcnt;
    spinlock_t legacy_rx_lock;
    u8 legacy_staging[OPENWSGNF_LEGACY_STAGING_SIZE];
    u32 legacy_staging_head;
    u32 legacy_staging_tail;
    u32 legacy_staging_max;
    u64 legacy_staging_drop;

    /* Fast Path (Raw L2 ring) state */
    bool fast_configured;
    bool fast_enabled;
    u32 fast_active_hook;
    struct openwsgnf_fast_config fast_cfg;
    u8 fast_local_mac[ETH_ALEN];
    struct openwsgnf_fast_meta *fast_meta;
    void *fast_rx_ring;
    void *fast_tx_ring;
    size_t fast_rx_bytes;
    size_t fast_tx_bytes;
    spinlock_t fast_rx_lock;
    wait_queue_head_t fast_rx_wq;
    struct packet_type fast_pt;

    /* Tracked non-promiscuous L2 multicast MACs registered on `dev` */
    u8 mcast_macs[OPENWSGNF_MAX_MCAST_MACS][ETH_ALEN];
    u32 mcast_count;
};

struct openwsgnf_net {
    struct mutex lock;
    struct list_head ctx_list;
    struct proc_dir_entry *proc_dir;
    struct proc_dir_entry *proc_debug;
    struct proc_dir_entry *proc_stats;
};

/* Shared pool & device helpers (openwsgnf_main.c) */
int openwsgnf_ensure_skb_pool(struct openwsgnf_ctx *ctx);
void openwsgnf_free_skb_pool(struct openwsgnf_ctx *ctx);
struct sk_buff *openwsgnf_take_tx_skb(struct openwsgnf_ctx *ctx);
void openwsgnf_clear_mcast_locked(struct openwsgnf_ctx *ctx);
int openwsgnf_add_mcast_locked(struct openwsgnf_ctx *ctx, const u8 mac[ETH_ALEN]);
int openwsgnf_del_mcast_locked(struct openwsgnf_ctx *ctx, const u8 mac[ETH_ALEN]);

/* Legacy V17.3 buffered lockstep parameters (openwsgnf_main.c) */
extern unsigned int legacy_jitter_slots;
extern unsigned int legacy_max_inflight;

/* Legacy V17.3 ABI implementation (openwsgnf_legacy.c) */
void openwsgnf_legacy_clear_shared(struct wsgnf_shared *shared);
int openwsgnf_legacy_ensure_sample_buf(struct openwsgnf_ctx *ctx);
int openwsgnf_legacy_enable_locked(struct openwsgnf_ctx *ctx);
int openwsgnf_legacy_disable_locked(struct openwsgnf_ctx *ctx, bool force_all);
int openwsgnf_legacy_tx_trigger(struct openwsgnf_ctx *ctx, u32 slot);

/* Fast Path Raw L2 ring implementation (openwsgnf_fast.c) */
void openwsgnf_fast_get_caps(struct openwsgnf_caps *caps);
int openwsgnf_fast_set_config_locked(struct openwsgnf_ctx *ctx,
                                     const struct openwsgnf_fast_config *cfg);
int openwsgnf_fast_enable_locked(struct openwsgnf_ctx *ctx);
int openwsgnf_fast_disable_locked(struct openwsgnf_ctx *ctx);
void openwsgnf_fast_cleanup_locked(struct openwsgnf_ctx *ctx);
long openwsgnf_fast_tx_kick(struct openwsgnf_ctx *ctx);
__poll_t openwsgnf_fast_poll(struct file *filp, poll_table *wait);

#endif /* OPENWSGNF_INTERNAL_H */
