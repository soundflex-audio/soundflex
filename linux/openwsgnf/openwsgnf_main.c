// SPDX-License-Identifier: GPL-2.0-only
/*
 * openwsgnf.ko - Dual-mode Linux kernel driver exposing /dev/wsgnf and
 * /proc/net/wsgnf/{debug,stats}:
 *   - 100% compatible with Waves SoundGrid V17.3.52.137 Legacy ABI by default;
 *   - Extended 0x7710+ Raw L2 Fast Path with mmap rings, poll()+NEED_WAKEUP,
 *     netdev_rx_handler_register (with dev_add_pack fallback), non-promiscuous
 *     multicast MAC management, and batch TX flushing.
 */

#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "openwsgnf_internal.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SoundFlex Project");
MODULE_DESCRIPTION("Dual-mode SoundGrid L2 driver (V17.3 wsgnf ABI + Raw L2 Fast Path)");
MODULE_VERSION("2.2");

unsigned int legacy_jitter_slots;
module_param(legacy_jitter_slots, uint, 0644);
MODULE_PARM_DESC(legacy_jitter_slots,
                 "Legacy RX staging buffer depth in slots (0=direct passthrough, 1..64=lockstep buffered)");

unsigned int legacy_max_inflight = 1;
module_param(legacy_max_inflight, uint, 0644);
MODULE_PARM_DESC(legacy_max_inflight,
                 "Max in-flight slots in shared rx_queue when buffered mode is enabled (1..2)");

static unsigned int openwsgnf_net_id;
static dev_t g_wsgnf_devno;
static struct cdev g_wsgnf_cdev;
static struct class *g_wsgnf_class;
static struct device *g_wsgnf_device;

/* ============================================================================
 * Preallocated 512 sk_buff TX Pool & Non-Promiscuous Multicast Helpers
 * ============================================================================ */

int openwsgnf_ensure_skb_pool(struct openwsgnf_ctx *ctx)
{
    u32 i;

    if (ctx->skb_pool[0])
        return 0;

    for (i = 0; i < WSGNF_SKB_POOL_SIZE; i++) {
        struct sk_buff *skb = __alloc_skb(OPENWSGNF_SKB_TOTAL_ALLOC,
                                          GFP_KERNEL, 0, NUMA_NO_NODE);
        if (!skb) {
            openwsgnf_free_skb_pool(ctx);
            return -ENOMEM;
        }
        skb_reserve(skb, OPENWSGNF_TX_HEADROOM);
        skb->priority = 15;
        skb->pkt_type = PACKET_OUTGOING;
        skb->dev = ctx->dev;
        ctx->skb_pool[i] = skb;
    }
    ctx->skb_pool_cursor = 0;
    return 0;
}

void openwsgnf_free_skb_pool(struct openwsgnf_ctx *ctx)
{
    u32 i;

    /* Fix original defect #1: release all 512 preallocated TX sk_buffs cleanly */
    for (i = 0; i < WSGNF_SKB_POOL_SIZE; i++) {
        if (ctx->skb_pool[i]) {
            kfree_skb(ctx->skb_pool[i]);
            ctx->skb_pool[i] = NULL;
        }
    }
    ctx->skb_pool_cursor = 0;
}

struct sk_buff *openwsgnf_take_tx_skb(struct openwsgnf_ctx *ctx)
{
    u32 probe;

    /* Scan up to 4 adjacent pool slots to avoid false busy stalls on out-of-order completions */
    for (probe = 0; probe < 4u; probe++) {
        u32 idx = (ctx->skb_pool_cursor + probe) & (WSGNF_SKB_POOL_SIZE - 1u);
        struct sk_buff *skb = ctx->skb_pool[idx];

        if (!skb || refcount_read(&skb->users) > 1)
            continue;

        ctx->skb_pool_cursor = idx + 1u;

        /* Reset linear buffer state with generous TX headroom for virtio_net / HW drivers */
        skb->data = skb->head + OPENWSGNF_TX_HEADROOM;
        skb_reset_tail_pointer(skb);
        skb->len = 0;
        skb->data_len = 0;
        skb->mac_len = 0;
        skb->hdr_len = 0;
        skb->cloned = 0;
        skb->ip_summed = CHECKSUM_NONE;
        skb->pkt_type = PACKET_OUTGOING;
        skb->priority = 15;
        skb->vlan_tci = 0;
        return skb;
    }
    return NULL;
}

void openwsgnf_clear_mcast_locked(struct openwsgnf_ctx *ctx)
{
    u32 i;

    if (ctx->dev) {
        for (i = 0; i < ctx->mcast_count; i++)
            dev_mc_del(ctx->dev, ctx->mcast_macs[i]);
    }
    ctx->mcast_count = 0;
}

int openwsgnf_add_mcast_locked(struct openwsgnf_ctx *ctx, const u8 mac[ETH_ALEN])
{
    u32 i;
    int rc;

    if (!ctx->dev)
        return -ENODEV;
    if (!is_multicast_ether_addr(mac) || is_broadcast_ether_addr(mac))
        return -EINVAL;

    for (i = 0; i < ctx->mcast_count; i++) {
        if (ether_addr_equal(ctx->mcast_macs[i], mac))
            return 0;
    }
    if (ctx->mcast_count >= OPENWSGNF_MAX_MCAST_MACS)
        return -ENOSPC;

    rc = dev_mc_add(ctx->dev, mac);
    if (rc)
        return rc;

    ether_addr_copy(ctx->mcast_macs[ctx->mcast_count], mac);
    ctx->mcast_count++;
    return 0;
}

int openwsgnf_del_mcast_locked(struct openwsgnf_ctx *ctx, const u8 mac[ETH_ALEN])
{
    u32 i;

    if (!ctx->dev)
        return -ENODEV;

    for (i = 0; i < ctx->mcast_count; i++) {
        if (ether_addr_equal(ctx->mcast_macs[i], mac)) {
            dev_mc_del(ctx->dev, mac);
            ctx->mcast_count--;
            if (i < ctx->mcast_count)
                ether_addr_copy(ctx->mcast_macs[i], ctx->mcast_macs[ctx->mcast_count]);
            return 0;
        }
    }
    return -ENOENT;
}

/* ============================================================================
 * Procfs: /proc/net/wsgnf/debug and /proc/net/wsgnf/stats (exact V17.3 format)
 * ============================================================================ */

static struct openwsgnf_ctx *wsgnf_proc_pick_ctx_locked(struct openwsgnf_net *net_priv)
{
    struct openwsgnf_ctx *ctx;

    list_for_each_entry(ctx, &net_priv->ctx_list, list_node) {
        if (ctx->legacy_enable_refcnt > 0)
            return ctx;
    }
    return list_first_entry(&net_priv->ctx_list, struct openwsgnf_ctx, list_node);
}

static int wsgnf_proc_show_debug(struct seq_file *m, void *v)
{
    struct openwsgnf_net *net_priv = m->private;
    struct openwsgnf_ctx *ctx;

    mutex_lock(&net_priv->lock);
    if (list_empty(&net_priv->ctx_list)) {
        seq_puts(m, "Device not opened\n");
    } else {
        ctx = wsgnf_proc_pick_ctx_locked(net_priv);
        seq_printf(m, "timestamp: 0x%x\n", READ_ONCE(ctx->shared->working_timestamp));
    }
    mutex_unlock(&net_priv->lock);
    return 0;
}

static int wsgnf_proc_show_stats(struct seq_file *m, void *v)
{
    struct openwsgnf_net *net_priv = m->private;
    struct openwsgnf_ctx *ctx;

    mutex_lock(&net_priv->lock);
    if (list_empty(&net_priv->ctx_list)) {
        seq_puts(m, "Device not opened\n");
    } else {
        struct wsgnf_stats st;
        unsigned long flags;
        u32 staging_depth, staging_max;
        u64 staging_drop;

        ctx = wsgnf_proc_pick_ctx_locked(net_priv);
        st = ctx->shared->stats;
        spin_lock_irqsave(&ctx->legacy_rx_lock, flags);
        staging_depth = ctx->legacy_staging_head - ctx->legacy_staging_tail;
        staging_max = ctx->legacy_staging_max;
        staging_drop = ctx->legacy_staging_drop;
        spin_unlock_irqrestore(&ctx->legacy_rx_lock, flags);

        seq_printf(m, "audio_rx_frames: %llu\n", st.audio_rx_frames);
        seq_printf(m, "audio_tx_frames: %llu\n", st.audio_tx_frames);
        seq_printf(m, "tx_queue_failed: %llu\n", st.tx_queue_failed);
        seq_printf(m, "tx_direct_failed: %llu\n", st.tx_direct_failed);
        seq_printf(m, "tx_busy_drop: %llu\n", st.tx_busy_drop);
        seq_printf(m, "tx_zero: %llu\n", st.tx_zero);
        seq_printf(m, "tx_sr_err: %llu\n", st.tx_sr_err);
        seq_printf(m, "all_frame_arrived: %llu\n", st.all_frame_arrived);
        seq_printf(m, "new_sync_frame: %llu\n", st.new_sync_frame);
        seq_printf(m, "rx_queue_full: %llu\n", st.rx_queue_full);
        seq_printf(m, "rx_lag_recover: %llu\n", st.rx_lag_recover);
        seq_printf(m, "resync: %llu\n", st.resync);
        seq_printf(m, "sync_reorder: %llu\n", st.sync_reorder);
        seq_printf(m, "shellinfo_rx_frames: %llu\n", st.shellinfo_rx_frames);
        seq_printf(m, "rx filter drop: %llu\n", st.rx_filter_drop);
        seq_printf(m, "rx_ioctl_skip: %llu\n", st.rx_ioctl_skip);
        seq_printf(m, "legacy_jitter_slots: %u\n", READ_ONCE(legacy_jitter_slots));
        seq_printf(m, "legacy_max_inflight: %u\n", READ_ONCE(legacy_max_inflight));
        seq_printf(m, "staging_depth: %u\n", staging_depth);
        seq_printf(m, "staging_max: %u\n", staging_max);
        seq_printf(m, "staging_drop: %llu\n", staging_drop);
    }
    mutex_unlock(&net_priv->lock);
    return 0;
}

static int wsgnf_proc_debug_open(struct inode *inode, struct file *file)
{
    return single_open(file, wsgnf_proc_show_debug, pde_data(inode));
}

static int wsgnf_proc_stats_open(struct inode *inode, struct file *file)
{
    return single_open(file, wsgnf_proc_show_stats, pde_data(inode));
}

static const struct proc_ops wsgnf_proc_debug_ops = {
    .proc_open = wsgnf_proc_debug_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static const struct proc_ops wsgnf_proc_stats_ops = {
    .proc_open = wsgnf_proc_stats_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

/* ============================================================================
 * Character Device File Operations (/dev/wsgnf)
 * ============================================================================ */

static int openwsgnf_open(struct inode *inode, struct file *filp)
{
    struct net *net = current->nsproxy->net_ns;
    struct openwsgnf_net *net_priv = net_generic(net, openwsgnf_net_id);
    struct openwsgnf_ctx *ctx;

    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    if (!ctx)
        return -ENOMEM;

    ctx->shared = alloc_pages_exact(WSGNF_SHARED_SIZE, GFP_KERNEL | __GFP_ZERO);
    if (!ctx->shared) {
        kfree(ctx);
        return -ENOMEM;
    }

    openwsgnf_legacy_clear_shared(ctx->shared);

    mutex_init(&ctx->lock);
    init_rwsem(&ctx->tx_rwsem);
    spin_lock_init(&ctx->legacy_rx_lock);
    spin_lock_init(&ctx->fast_rx_lock);
    init_waitqueue_head(&ctx->fast_rx_wq);
    ctx->net = net;
    ctx->net_priv = net_priv;

    mutex_lock(&net_priv->lock);
    list_add_tail(&ctx->list_node, &net_priv->ctx_list);
    mutex_unlock(&net_priv->lock);

    filp->private_data = ctx;
    return 0;
}

static int openwsgnf_release(struct inode *inode, struct file *filp)
{
    struct openwsgnf_ctx *ctx = filp->private_data;
    struct openwsgnf_net *net_priv;

    if (!ctx)
        return 0;

    net_priv = ctx->net_priv;

    mutex_lock(&ctx->lock);
    down_write(&ctx->tx_rwsem);
    openwsgnf_fast_cleanup_locked(ctx);
    openwsgnf_legacy_disable_locked(ctx, true);
    openwsgnf_clear_mcast_locked(ctx);

    if (ctx->dev) {
        dev_put(ctx->dev);
        ctx->dev = NULL;
    }

    openwsgnf_free_skb_pool(ctx);

    if (ctx->sample_vmalloc) {
        vfree(ctx->sample_vmalloc);
        ctx->sample_vmalloc = NULL;
    }
    up_write(&ctx->tx_rwsem);
    mutex_unlock(&ctx->lock);

    /* Remove from netns list BEFORE freeing ctx->shared so procfs never sees freed memory */
    mutex_lock(&net_priv->lock);
    list_del(&ctx->list_node);
    mutex_unlock(&net_priv->lock);

    if (ctx->shared) {
        free_pages_exact(ctx->shared, WSGNF_SHARED_SIZE);
        ctx->shared = NULL;
    }

    filp->private_data = NULL;
    kfree(ctx);
    return 0;
}

static int remap_vmalloc_range_pages(struct vm_area_struct *vma,
                                     void *vm_base,
                                     size_t byte_offset,
                                     size_t len)
{
    size_t off;
    unsigned long uva = vma->vm_start;

    for (off = 0; off < len; off += PAGE_SIZE) {
        unsigned long pfn = vmalloc_to_pfn((u8 *)vm_base + byte_offset + off);
        int rc = remap_pfn_range(vma, uva + off, pfn, PAGE_SIZE, vma->vm_page_prot);

        if (rc)
            return rc;
    }
    return 0;
}

static int openwsgnf_mmap(struct file *filp, struct vm_area_struct *vma)
{
    struct openwsgnf_ctx *ctx = filp->private_data;
    size_t len = (size_t)(vma->vm_end - vma->vm_start);
    unsigned long pgoff = vma->vm_pgoff;
    int rc;

    if (!ctx)
        return -EINVAL;
    if (len == 0)
        return -ENOMEM;

    mutex_lock(&ctx->lock);

    if (pgoff <= WSGNF_MMAP_PGOFF_CH_MAX) {
        /* Legacy 64 MiB sample buffer: vm_pgoff << 14, supports 1-page and 16KiB VRB double-map */
        u64 byte_off = (u64)pgoff << WSGNF_CHANNEL_SHIFT_BYTES;

        if ((len & (PAGE_SIZE - 1u)) != 0 || byte_off + len > WSGNF_SAMPLE_BUF_SIZE) {
            rc = -EINVAL;
            goto out_unlock;
        }
        rc = openwsgnf_legacy_ensure_sample_buf(ctx);
        if (rc)
            goto out_unlock;
        rc = remap_vmalloc_range_pages(vma, ctx->sample_vmalloc, (size_t)byte_off, len);
        goto out_unlock;
    }

    if (pgoff == WSGNF_MMAP_PGOFF_SHARED) {
        /* Legacy 0x1EC00 (31 pages = 0x1F000) physically contiguous shared state */
        unsigned long pfn;

        if (len > ((size_t)WSGNF_SHARED_ALLOC_PAGES << PAGE_SHIFT)) {
            rc = -EINVAL;
            goto out_unlock;
        }
        pfn = virt_to_phys(ctx->shared) >> PAGE_SHIFT;
        rc = remap_pfn_range(vma, vma->vm_start, pfn, len, vma->vm_page_prot);
        goto out_unlock;
    }

    if (ctx->fast_configured) {
        if (pgoff == OPENWSGNF_MMAP_PGOFF_META) {
            unsigned long pfn;

            if (len > OPENWSGNF_FAST_META_SIZE) {
                rc = -EINVAL;
                goto out_unlock;
            }
            pfn = virt_to_phys(ctx->fast_meta) >> PAGE_SHIFT;
            rc = remap_pfn_range(vma, vma->vm_start, pfn, len, vma->vm_page_prot);
            goto out_unlock;
        }
        if (pgoff == OPENWSGNF_MMAP_PGOFF_RX) {
            if ((len & (PAGE_SIZE - 1u)) != 0 || len > ctx->fast_rx_bytes) {
                rc = -EINVAL;
                goto out_unlock;
            }
            rc = remap_vmalloc_range_pages(vma, ctx->fast_rx_ring, 0, len);
            goto out_unlock;
        }
        if (pgoff == OPENWSGNF_MMAP_PGOFF_TX) {
            if ((len & (PAGE_SIZE - 1u)) != 0 || len > ctx->fast_tx_bytes) {
                rc = -EINVAL;
                goto out_unlock;
            }
            rc = remap_vmalloc_range_pages(vma, ctx->fast_tx_ring, 0, len);
            goto out_unlock;
        }
    }

    /* vm_pgoff == 0x1000 or out-of-bounds => exact Legacy -EFAULT */
    rc = -EFAULT;

out_unlock:
    mutex_unlock(&ctx->lock);
    return rc;
}

static int set_eth_index_locked(struct openwsgnf_ctx *ctx, u32 ifindex)
{
    struct openwsgnf_net *net_priv = ctx->net_priv;
    struct openwsgnf_ctx *other;
    struct net_device *new_dev;
    u32 i;

    if (ctx->legacy_enable_refcnt > 0 || ctx->fast_enabled)
        return -EBUSY;

    /* Detach any previous device cleanly first */
    openwsgnf_clear_mcast_locked(ctx);
    if (ctx->dev) {
        dev_put(ctx->dev);
        ctx->dev = NULL;
    }

    new_dev = dev_get_by_index(ctx->net, ifindex);
    if (!new_dev)
        return -WSGNF_IOCTL_ERR_BAD_ETH_INDEX;

    /* Prevent two open handles from binding the exact same net_device simultaneously */
    mutex_lock(&net_priv->lock);
    list_for_each_entry(other, &net_priv->ctx_list, list_node) {
        if (other != ctx && other->dev == new_dev) {
            mutex_unlock(&net_priv->lock);
            dev_put(new_dev);
            return -EBUSY;
        }
    }
    ctx->dev = new_dev;
    mutex_unlock(&net_priv->lock);

    for (i = 0; i < WSGNF_SKB_POOL_SIZE; i++) {
        if (ctx->skb_pool[i])
            ctx->skb_pool[i]->dev = new_dev;
    }

    if (ctx->fast_configured && is_zero_ether_addr(ctx->fast_cfg.local_mac))
        ether_addr_copy(ctx->fast_local_mac, new_dev->dev_addr);

    return 0;
}

static long openwsgnf_unlocked_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    struct openwsgnf_ctx *ctx = filp->private_data;
    long rc = 0;

    if (!ctx)
        return -EINVAL;

    /* Hot-path TX triggers take read lock on tx_rwsem to stay race-free against config changes */
    if (cmd == WSGNF_IOCTL_TX_TRIGGER) {
        down_read(&ctx->tx_rwsem);
        rc = openwsgnf_legacy_tx_trigger(ctx, (u32)arg);
        up_read(&ctx->tx_rwsem);
        return rc;
    }
    if (cmd == OPENWSGNF_IOC_TX_KICK) {
        down_read(&ctx->tx_rwsem);
        rc = openwsgnf_fast_tx_kick(ctx);
        up_read(&ctx->tx_rwsem);
        return rc;
    }

    switch (cmd) {
    /* --- Legacy V17.3 ioctls --- */
    case WSGNF_IOCTL_SET_ETH_INDEX:
        mutex_lock(&ctx->lock);
        down_write(&ctx->tx_rwsem);
        rc = set_eth_index_locked(ctx, (u32)arg);
        up_write(&ctx->tx_rwsem);
        mutex_unlock(&ctx->lock);
        return rc;

    case WSGNF_IOCTL_ENABLE:
        mutex_lock(&ctx->lock);
        rc = openwsgnf_legacy_enable_locked(ctx);
        mutex_unlock(&ctx->lock);
        return rc;

    case WSGNF_IOCTL_DISABLE:
        mutex_lock(&ctx->lock);
        rc = openwsgnf_legacy_disable_locked(ctx, false);
        mutex_unlock(&ctx->lock);
        return rc;

    /* --- Extended Fast Path ioctls (0x7710..0x7717) --- */
    case OPENWSGNF_IOC_GET_CAPS: {
        struct openwsgnf_caps caps;

        openwsgnf_fast_get_caps(&caps);
        if (copy_to_user((void __user *)arg, &caps, sizeof(caps)))
            return -EFAULT;
        return 0;
    }

    case OPENWSGNF_IOC_SET_FAST_CONFIG: {
        struct openwsgnf_fast_config cfg;

        if (copy_from_user(&cfg, (const void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        mutex_lock(&ctx->lock);
        down_write(&ctx->tx_rwsem);
        rc = openwsgnf_fast_set_config_locked(ctx, &cfg);
        up_write(&ctx->tx_rwsem);
        mutex_unlock(&ctx->lock);
        return rc;
    }

    case OPENWSGNF_IOC_FAST_ENABLE:
        mutex_lock(&ctx->lock);
        down_write(&ctx->tx_rwsem);
        rc = openwsgnf_fast_enable_locked(ctx);
        up_write(&ctx->tx_rwsem);
        mutex_unlock(&ctx->lock);
        return rc;

    case OPENWSGNF_IOC_FAST_DISABLE:
        mutex_lock(&ctx->lock);
        down_write(&ctx->tx_rwsem);
        rc = openwsgnf_fast_disable_locked(ctx);
        up_write(&ctx->tx_rwsem);
        mutex_unlock(&ctx->lock);
        return rc;

    case OPENWSGNF_IOC_GET_FAST_STATS: {
        struct openwsgnf_fast_stats st;

        mutex_lock(&ctx->lock);
        if (!ctx->fast_meta) {
            mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        st = ctx->fast_meta->stats;
        mutex_unlock(&ctx->lock);
        if (copy_to_user((void __user *)arg, &st, sizeof(st)))
            return -EFAULT;
        return 0;
    }

    case OPENWSGNF_IOC_ADD_MCAST: {
        struct openwsgnf_mac_arg m;

        if (copy_from_user(&m, (const void __user *)arg, sizeof(m)))
            return -EFAULT;
        mutex_lock(&ctx->lock);
        rc = openwsgnf_add_mcast_locked(ctx, m.mac);
        mutex_unlock(&ctx->lock);
        return rc;
    }

    case OPENWSGNF_IOC_DEL_MCAST: {
        struct openwsgnf_mac_arg m;

        if (copy_from_user(&m, (const void __user *)arg, sizeof(m)))
            return -EFAULT;
        mutex_lock(&ctx->lock);
        rc = openwsgnf_del_mcast_locked(ctx, m.mac);
        mutex_unlock(&ctx->lock);
        return rc;
    }

    default:
        return -EINVAL;
    }
}

static const struct file_operations openwsgnf_fops = {
    .owner = THIS_MODULE,
    .open = openwsgnf_open,
    .release = openwsgnf_release,
    .mmap = openwsgnf_mmap,
    .unlocked_ioctl = openwsgnf_unlocked_ioctl,
    .poll = openwsgnf_fast_poll,
};

/* ============================================================================
 * Per-NetNS & Module Init / Exit
 * ============================================================================ */

static int __net_init openwsgnf_net_init(struct net *net)
{
    struct openwsgnf_net *net_priv = net_generic(net, openwsgnf_net_id);

    mutex_init(&net_priv->lock);
    INIT_LIST_HEAD(&net_priv->ctx_list);

    net_priv->proc_dir = proc_mkdir(WSGNF_PROC_DIR, net->proc_net);
    if (!net_priv->proc_dir)
        return -ENOMEM;

    net_priv->proc_debug = proc_create_data("debug", 0444, net_priv->proc_dir,
                                            &wsgnf_proc_debug_ops, net_priv);
    net_priv->proc_stats = proc_create_data("stats", 0444, net_priv->proc_dir,
                                            &wsgnf_proc_stats_ops, net_priv);
    if (!net_priv->proc_debug || !net_priv->proc_stats) {
        remove_proc_subtree(WSGNF_PROC_DIR, net->proc_net);
        net_priv->proc_dir = NULL;
        net_priv->proc_debug = NULL;
        net_priv->proc_stats = NULL;
        return -ENOMEM;
    }
    return 0;
}

static void __net_exit openwsgnf_net_exit(struct net *net)
{
    struct openwsgnf_net *net_priv = net_generic(net, openwsgnf_net_id);

    if (net_priv->proc_dir) {
        remove_proc_subtree(WSGNF_PROC_DIR, net->proc_net);
        net_priv->proc_dir = NULL;
        net_priv->proc_debug = NULL;
        net_priv->proc_stats = NULL;
    }
}

static struct pernet_operations openwsgnf_net_ops = {
    .init = openwsgnf_net_init,
    .exit = openwsgnf_net_exit,
    .id = &openwsgnf_net_id,
    .size = sizeof(struct openwsgnf_net),
};

static int __init openwsgnf_init(void)
{
    int rc;

    rc = register_pernet_subsys(&openwsgnf_net_ops);
    if (rc)
        return rc;

    rc = alloc_chrdev_region(&g_wsgnf_devno, 0, 1, WSGNF_CHRDEV_NAME);
    if (rc)
        goto err_pernet;

    cdev_init(&g_wsgnf_cdev, &openwsgnf_fops);
    g_wsgnf_cdev.owner = THIS_MODULE;
    rc = cdev_add(&g_wsgnf_cdev, g_wsgnf_devno, 1);
    if (rc)
        goto err_chrdev;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    g_wsgnf_class = class_create(WSGNF_CLASS_NAME);
#else
    g_wsgnf_class = class_create(THIS_MODULE, WSGNF_CLASS_NAME);
#endif
    if (IS_ERR(g_wsgnf_class)) {
        rc = PTR_ERR(g_wsgnf_class);
        g_wsgnf_class = NULL;
        goto err_cdev;
    }

    g_wsgnf_device = device_create(g_wsgnf_class, NULL, g_wsgnf_devno, NULL, WSGNF_DEVICE_NAME);
    if (IS_ERR(g_wsgnf_device)) {
        rc = PTR_ERR(g_wsgnf_device);
        g_wsgnf_device = NULL;
        goto err_class;
    }

    pr_info("openwsgnf: loaded (/dev/%s, Dual-mode Legacy V17.3 + Fast Path v%u)\n",
            WSGNF_DEVICE_NAME, OPENWSGNF_ABI_VERSION);
    return 0;

err_class:
    class_destroy(g_wsgnf_class);
    g_wsgnf_class = NULL;
err_cdev:
    cdev_del(&g_wsgnf_cdev);
err_chrdev:
    unregister_chrdev_region(g_wsgnf_devno, 1);
err_pernet:
    unregister_pernet_subsys(&openwsgnf_net_ops);
    return rc;
}

static void __exit openwsgnf_exit(void)
{
    device_destroy(g_wsgnf_class, g_wsgnf_devno);
    class_destroy(g_wsgnf_class);
    cdev_del(&g_wsgnf_cdev);
    unregister_chrdev_region(g_wsgnf_devno, 1);
    unregister_pernet_subsys(&openwsgnf_net_ops);
    pr_info("openwsgnf: unloaded\n");
}

module_init(openwsgnf_init);
module_exit(openwsgnf_exit);
