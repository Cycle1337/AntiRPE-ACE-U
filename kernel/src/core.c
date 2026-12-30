// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/kobject.h>
#include <linux/list.h>
#include <linux/random.h>
#include <linux/version.h>

#include "antirpe.h"

/*
 * Workaround for android12-5.10 GKI vs third-party toolchain mismatch where
 * __stack_chk_guard may not be exported by the target kernel.
 */
#if defined(CONFIG_STACKPROTECTOR) && defined(CONFIG_ARM64) && \
    defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK)
#include <linux/stackprotector.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) static void __init ar_init_stack_canary(void)
{
	unsigned long canary;

	get_random_bytes(&canary, sizeof(canary));
	canary ^= LINUX_VERSION_CODE;
	canary &= CANARY_MASK;
	__stack_chk_guard = canary;
}

static int __init antirpe_real_init(void);

__attribute__((naked)) int __init antirpe_init_entry(void)
{
	asm("mov x19, x30;\n"
	    "bl ar_init_stack_canary;\n"
	    "mov x30, x19;\n"
	    "b antirpe_real_init;\n");
}
#define AR_USE_EARLY_ENTRY 1
#else
#define AR_USE_EARLY_ENTRY 0
#endif

/* Module parameters (0400/0 to prevent leaking configuration in /sys/module). */
module_param_named(drm_guard, g_ar_cfg.enable_drm_guard, bool, 0);
MODULE_PARM_DESC(drm_guard, "Shadow DRM card0 fd theft and return decoy frames (default: 1)");

module_param_named(mem_guard, g_ar_cfg.enable_mem_guard, bool, 0);
MODULE_PARM_DESC(mem_guard, "Shadow CoW sink for surfaceflinger/composer memory writes (default: 1)");

module_param_named(lpe_guard, g_ar_cfg.enable_lpe_guard, bool, 0);
MODULE_PARM_DESC(lpe_guard, "Neutralize /proc/pmicwd, /dev/mem, /proc/kcore, module loads (default: 1)");

module_param_named(mount_guard, g_ar_cfg.enable_mount_guard, bool, 0);
MODULE_PARM_DESC(mount_guard, "Neutralize raw /dev/block/* mountdata remounts (default: 1)");

module_param_named(supercall_guard, g_ar_cfg.enable_supercall_guard, bool, 0);
MODULE_PARM_DESC(supercall_guard, "Cloak APatch SuperKey (truncate/45) and prctl magic probes (default: 1)");

module_param_named(sc_guard, g_ar_cfg.enable_sc_guard, bool, 0);
MODULE_PARM_DESC(sc_guard, "Enable anti-side-channel filters for modules/kallsyms/kprobes/kmsg (default: 1)");

module_param_named(stealth, g_ar_cfg.stealth, bool, 0);
MODULE_PARM_DESC(stealth, "Unlink module from /proc/modules & sysfs after init (disables rmmod, default: 0)");

module_param_named(pmicwd_honeypot, g_ar_cfg.pmicwd_honeypot, bool, 0);
MODULE_PARM_DESC(pmicwd_honeypot, "Create benign /proc/pmicwd honeypot if absent (default: 0)");

module_param_named(spoof_bootstate, g_ar_cfg.spoof_bootstate, bool, 0);
MODULE_PARM_DESC(spoof_bootstate, "Report locked/green boot state in /proc/cmdline & bootconfig (default: 1)");

module_param_named(mountdata_mode, g_ar_cfg.mountdata_mode, int, 0);
MODULE_PARM_DESC(mountdata_mode, "0=audit, 1=EBUSY, 2=sanitized read-only bind (default: 2)");

module_param_named(protect_root_probes, g_ar_cfg.protect_from_root_probes, bool, 0);
MODULE_PARM_DESC(protect_root_probes, "Apply anti-probe filters even to non-allowlisted UID 0 processes (default: 1)");

module_param_named(min_app_uid, g_ar_cfg.min_app_uid, uint, 0);
MODULE_PARM_DESC(min_app_uid, "Minimum Android app UID considered untrusted (default: 10000)");

module_param_string(target_comms, g_ar_cfg.target_comms_raw,
		    sizeof(g_ar_cfg.target_comms_raw), 0);
module_param_string(allow_comms, g_ar_cfg.allow_comms_raw,
		    sizeof(g_ar_cfg.allow_comms_raw), 0);
module_param_string(protected_mods, g_ar_cfg.protected_mods_raw,
		    sizeof(g_ar_cfg.protected_mods_raw), 0);
module_param_string(protected_keywords, g_ar_cfg.protected_keywords_raw,
		    sizeof(g_ar_cfg.protected_keywords_raw), 0);
module_param_string(protected_phys, g_ar_cfg.protected_phys_raw,
		    sizeof(g_ar_cfg.protected_phys_raw), 0);

static bool is_unlinked;

unsigned long antirpe_self_module_size(void)
{
	struct module *m = THIS_MODULE;
	unsigned long total = 0;

	if (!m)
		return 0;

#if ANTIRPE_HAVE_MOD_MEM
	{
		int t;
		for (t = 0; t < MOD_MEM_NUM_TYPES; t++)
			total += m->mem[t].size;
	}
#else
	total = m->core_layout.size + m->init_layout.size;
#endif
	return total;
}

static void stealth_unlink_self(void)
{
	if (is_unlinked || !THIS_MODULE)
		return;

	list_del_init(&THIS_MODULE->list);
	kobject_del(&THIS_MODULE->mkobj.kobj);
	is_unlinked = true;
}

static int __init antirpe_real_init(void)
{
	int ret;

#ifndef __aarch64__
	return -ENOTSUPP;
#endif

	ret = antirpe_policy_init();
	if (ret)
		return ret;

	ret = antirpe_symbols_init();
	if (ret)
		goto err_policy;

	ret = antirpe_syscall_init();
	if (ret)
		goto err_policy;

	ret = antirpe_fops_init();
	if (ret)
		goto err_syscall;

	antirpe_sc_init();
	antirpe_drm_init();
	antirpe_memguard_init();
	antirpe_lpe_init();
	antirpe_mount_init();
	antirpe_supercall_init();

	if (g_ar_cfg.stealth)
		stealth_unlink_self();

	ar_dbg("initialized v%s (stealth=%d mount_mode=%d)\n",
	       ANTIRPE_VERSION_STR, g_ar_cfg.stealth, g_ar_cfg.mountdata_mode);
	return 0;

err_syscall:
	antirpe_syscall_exit();
err_policy:
	antirpe_policy_exit();
	return ret;
}

static void __exit antirpe_exit(void)
{
	antirpe_supercall_exit();
	antirpe_mount_exit();
	antirpe_lpe_exit();
	antirpe_memguard_exit();
	antirpe_drm_exit();
	antirpe_sc_exit();
	antirpe_fops_exit();
	antirpe_syscall_exit();
	antirpe_policy_exit();
	ar_dbg("unloaded\n");
}

#if AR_USE_EARLY_ENTRY
module_init(antirpe_init_entry);
#else
module_init(antirpe_real_init);
#endif
module_exit(antirpe_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Cycle1337");
MODULE_DESCRIPTION("Stealth defensive kernel module for Android GKI 5.10-6.18");
MODULE_VERSION(ANTIRPE_VERSION_STR);
ANTIRPE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#endif
