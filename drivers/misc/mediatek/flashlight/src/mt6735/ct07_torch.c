/*
 * CT07 torch: the LED on the top edge is not a camera flash. It hangs on the
 * "torch" pin of the flashlight node (GPIO21), while the stock camera
 * flashlight driver here drives an LM3642 the phone does not have.
 *
 *   /sys/class/flash_led/flash_led_class/device   0: off, 1: on
 *
 * Same path as the stock firmware's torch (its FlashlightJNI app wrote there).
 *
 * constant_flashlight calls ct07_torch_set() too, so the camera HAL (torch
 * mode, Android's torch tile) lights the same LED. Like the stock FL_Enable,
 * the flash pin (GPIO59) is held low and only the torch pin is driven.
 */
#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/pinctrl/consumer.h>
#include <linux/platform_device.h>

#include "ct07_torch.h"

static struct pinctrl *ct07_torch_pinctrl;
static struct pinctrl_state *ct07_torch_on, *ct07_torch_off, *ct07_flash_off;
static DEFINE_MUTEX(ct07_torch_lock);
static int ct07_torch_state;
static bool ct07_torch_ready;

/* Process context only: callers are sysfs, the flashlight ioctl and its timeout work. */
int ct07_torch_set(int on)
{
	int ret;

	mutex_lock(&ct07_torch_lock);
	if (!ct07_torch_ready) {
		mutex_unlock(&ct07_torch_lock);
		return -ENODEV;
	}
	if (ct07_flash_off)
		pinctrl_select_state(ct07_torch_pinctrl, ct07_flash_off);
	ret = pinctrl_select_state(ct07_torch_pinctrl, on ? ct07_torch_on : ct07_torch_off);
	if (!ret)
		ct07_torch_state = on;
	mutex_unlock(&ct07_torch_lock);
	return ret;
}
EXPORT_SYMBOL(ct07_torch_set);

static ssize_t device_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sprintf(buf, "%d\n", ct07_torch_state);
}

static ssize_t device_store(struct device *dev, struct device_attribute *attr,
			    const char *buf, size_t count)
{
	unsigned long v;
	int ret;

	ret = kstrtoul(buf, 0, &v);
	if (ret)
		return ret;
	ret = ct07_torch_set(v != 0);
	return ret ? ret : count;
}
static DEVICE_ATTR(device, 0664, device_show, device_store);

static int ct07_torch_probe(struct platform_device *pdev)
{
	struct class *cls;
	struct device *dev;

	ct07_torch_pinctrl = devm_pinctrl_get(&pdev->dev);
	if (IS_ERR(ct07_torch_pinctrl))
		return PTR_ERR(ct07_torch_pinctrl);
	ct07_torch_on = pinctrl_lookup_state(ct07_torch_pinctrl, "torch_high");
	ct07_torch_off = pinctrl_lookup_state(ct07_torch_pinctrl, "torch_low");
	if (IS_ERR(ct07_torch_on) || IS_ERR(ct07_torch_off)) {
		dev_err(&pdev->dev, "no torch_high/torch_low pin states\n");
		return -ENODEV;
	}
	ct07_flash_off = pinctrl_lookup_state(ct07_torch_pinctrl, "flash_low");
	if (IS_ERR(ct07_flash_off))
		ct07_flash_off = NULL;
	mutex_lock(&ct07_torch_lock);
	ct07_torch_ready = true;
	mutex_unlock(&ct07_torch_lock);
	ct07_torch_set(0);

	cls = class_create(THIS_MODULE, "flash_led");
	if (IS_ERR(cls))
		return PTR_ERR(cls);
	/* No parent: "device" is the attribute, not the parent link. */
	dev = device_create(cls, NULL, 0, NULL, "flash_led_class");
	if (IS_ERR(dev)) {
		class_destroy(cls);
		return PTR_ERR(dev);
	}
	return device_create_file(dev, &dev_attr_device);
}

static void ct07_torch_shutdown(struct platform_device *pdev)
{
	if (ct07_torch_state)
		ct07_torch_set(0);
}

static const struct of_device_id ct07_torch_of_match[] = {
	{ .compatible = "mediatek,mt6735-flashlight" },
	{},
};

static struct platform_driver ct07_torch_driver = {
	.probe = ct07_torch_probe,
	.shutdown = ct07_torch_shutdown,
	.driver = {
		.name = "ct07_torch",
		.owner = THIS_MODULE,
		.of_match_table = ct07_torch_of_match,
	},
};
module_platform_driver(ct07_torch_driver);
