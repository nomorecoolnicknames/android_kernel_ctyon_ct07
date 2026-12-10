/*
 * Key-press input boost for the Ctyon CT07.
 *
 * MediaTek's stock boosts react only to the touch screen (BTN_TOUCH) and
 * expect PerfService in userspace; LineageOS has neither, and the CT07 is
 * a keypad phone. Without a boost, a key press that starts a scroll or an
 * app launch is handled on one core near the bottom of the frequency table
 * until the interactive governor and the hotplug strategy notice the load,
 * tens of milliseconds later.
 *
 * On a key press or autorepeat:
 *  - the interactive governor is pulsed to hispeed_freq for cpu_boost_ms;
 *  - the hotplug strategy keeps boost_cores cores online for core_boost_ms
 *    after the last key, then the previous minimum is restored.
 *
 * All four cores, for 3 s: UI thread, RenderThread, SurfaceFlinger and the
 * HWC/SPI threads run at once, and with two cores the app waits for its
 * buffer (Settings D-pad scroll: frame p50 34 ms with 2 cores, 11 ms with 3,
 * 7.7 ms with 4).
 *
 * Tunables: /sys/module/ct07_input_boost/parameters/
 * (enabled, cpu_boost_ms, core_boost_ms, boost_cores).
 */

#define pr_fmt(fmt) "ct07_input_boost: " fmt

#include <linux/init.h>
#include <linux/input.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/time.h>
#include <linux/workqueue.h>
#include <mt-plat/mt_hotplug_strategy.h>

extern void cpufreq_interactive_input_boost(unsigned int duration_us);

static bool enabled = true;
module_param(enabled, bool, 0644);

static unsigned int cpu_boost_ms = 300;
module_param(cpu_boost_ms, uint, 0644);

static unsigned int core_boost_ms = 3000;
module_param(core_boost_ms, uint, 0644);

static unsigned int boost_cores = 4;
module_param(boost_cores, uint, 0644);

static DEFINE_MUTEX(boost_lock);
static bool cores_boosted;
static unsigned int saved_base;
static unsigned int applied_base;

static void ib_unboost_fn(struct work_struct *work)
{
	unsigned int little = 0, big = 0;

	mutex_lock(&boost_lock);
	if (cores_boosted) {
		/* Leave the minimum alone if someone else changed it meanwhile. */
		if (!hps_get_cpu_num_base(BASE_PERF_SERV, &little, &big) &&
		    little == applied_base)
			hps_set_cpu_num_base(BASE_PERF_SERV, saved_base, big);
		cores_boosted = false;
	}
	mutex_unlock(&boost_lock);
}
static DECLARE_DELAYED_WORK(ib_unboost_work, ib_unboost_fn);

static void ib_boost_fn(struct work_struct *work)
{
	unsigned int little = 0, big = 0;

	if (cpu_boost_ms)
		cpufreq_interactive_input_boost(cpu_boost_ms * USEC_PER_MSEC);

	if (!boost_cores || !core_boost_ms)
		return;

	mutex_lock(&boost_lock);
	if (!cores_boosted &&
	    !hps_get_cpu_num_base(BASE_PERF_SERV, &little, &big) &&
	    little < boost_cores &&
	    !hps_set_cpu_num_base(BASE_PERF_SERV, boost_cores, big)) {
		saved_base = little;
		applied_base = boost_cores;
		cores_boosted = true;
	}
	mutex_unlock(&boost_lock);

	if (cores_boosted)
		mod_delayed_work(system_wq, &ib_unboost_work,
				 msecs_to_jiffies(core_boost_ms));
}
static DECLARE_WORK(ib_boost_work, ib_boost_fn);

static void ib_event(struct input_handle *handle, unsigned int type,
		     unsigned int code, int value)
{
	/* value: 1 press, 2 autorepeat, 0 release */
	if (!enabled || type != EV_KEY || value == 0)
		return;

	queue_work(system_highpri_wq, &ib_boost_work);
}

static int ib_connect(struct input_handler *handler, struct input_dev *dev,
		      const struct input_device_id *id)
{
	struct input_handle *handle;
	int error;

	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle)
		return -ENOMEM;

	handle->dev = dev;
	handle->handler = handler;
	handle->name = "ct07_input_boost";

	error = input_register_handle(handle);
	if (error)
		goto err_free;

	error = input_open_device(handle);
	if (error)
		goto err_unregister;

	return 0;

err_unregister:
	input_unregister_handle(handle);
err_free:
	kfree(handle);
	return error;
}

static void ib_disconnect(struct input_handle *handle)
{
	input_close_device(handle);
	input_unregister_handle(handle);
	kfree(handle);
}

static const struct input_device_id ib_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT,
		.evbit = { BIT_MASK(EV_KEY) },
	},
	{ },
};

static struct input_handler ib_handler = {
	.event		= ib_event,
	.connect	= ib_connect,
	.disconnect	= ib_disconnect,
	.name		= "ct07_input_boost",
	.id_table	= ib_ids,
};

static int __init ct07_input_boost_init(void)
{
	int ret = input_register_handler(&ib_handler);

	if (ret)
		pr_err("cannot register input handler: %d\n", ret);
	return ret;
}
late_initcall(ct07_input_boost_init);
