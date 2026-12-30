#include <string.h>
#include "hw.h"
#include "settings.h"
#include "sfr.h"
#include "stp.h"
#include "switch.h"

__xdata settings_t settings;
__xdata bool settings_frozen;
static __xdata settings_t other;
static __xdata bool second;            // the current copy is in the second sector

static const __code uint8_t magic[4] = {'G', '5', 'U', '3'};
static const __code char default_cfgversion[] = "0123456789abcdef";       // what an unadopted UniFi device says

static uint8_t sum_of(const __xdata settings_t *s)
{
    const __xdata uint8_t *p = (const __xdata uint8_t *)s;
    uint8_t sum = 0;
    uint16_t n = sizeof *s;
    while (n--) sum += *p++;
    return sum;
}

static bool load(uint32_t at, __xdata settings_t *to)
{
    flash_read(at, (__xdata uint8_t *)to, sizeof *to);
    return !memcmp(to->magic, magic, 4) && sum_of(to) == 0x5A;
}

void settings_load(void)
{
    bool a = load(FLASH_SETTINGS, &settings), b = load(FLASH_SETTINGS + FLASH_SECTOR, &other);
    second = b && (!a || other.number > settings.number);
    if (second) memcpy(&settings, &other, sizeof settings);
    if (!a && !b) {
        memset(&settings, 0, sizeof settings);
        settings_forget_adoption();
    }
    // Saved by a version that could do less: the controller sends its config once more when this is not the one it knows
    if (settings.adopted && settings.network.stp == STP_NEVER_SET) memcpy(settings.cfgversion, default_cfgversion, 17);
}

bool settings_save(void)
{
    uint32_t at = second ? FLASH_SETTINGS : FLASH_SETTINGS + FLASH_SECTOR;
    uint16_t i;
    if (settings_frozen) return false;
    memcpy(settings.magic, magic, 4);
    settings.number++;
    settings.sum = 0;
    settings.sum = 0x5A - sum_of(&settings);
    if (flash_erase_sector(at))
        for (i = sizeof settings; i--;)          // from the end, so the magic comes last: a copy that has it is whole
            if (!flash_program_byte(at + i, ((__xdata uint8_t *)&settings)[i])) break;
    if (!load(at, &other) || memcmp(&other, &settings, sizeof settings)) {
        put_text("settings: could not be written\n");
        return false;
    }
    second = !second;
    return true;
}

void settings_forget_adoption(void)
{
    settings.adopted = false;
    memset(settings.key, 0, 16);
    memset(settings.server_time, 0, sizeof settings.server_time);
    memcpy(settings.cfgversion, default_cfgversion, 17);
    network_defaults(&settings.network);
    settings.dark = false;
}

void settings_defaults(void)
{
    settings_frozen = false;               // a config on trial goes with the rest
    memset(settings.controller, 0, 4);
    memset(settings.password, 0, PASSWORD);
    settings_forget_adoption();
    settings_save();
    // The other copy still holds the key
    flash_erase_sector(second ? FLASH_SETTINGS : FLASH_SETTINGS + FLASH_SECTOR);
}

// The reset button pulls pin 1 low, as Netgear's firmware reads it. It counts only after it was seen released, so one
// that is stuck does not reset the switch at every start. The lights come on when letting go means the defaults.
__xdata bool button_long;

void button_poll(void)
{
    static __xdata bool released, held;
    static __xdata uint32_t since;
    if ((old_chip ? PIN_IN : reg_read(0x1D19)) & 2) {
        if (button_long) {
            put_text("reset button: back to the defaults\n");
            settings_defaults();
            restart();
        }
        released = true;
        held = false;
        return;
    }
    if (!released) return;
    if (!held) {
        held = true;
        since = uptime;
    } else if (uptime - since > 15) {
        put_text("reset button: to the bootloader\n");
        network_leave();
    } else if (uptime - since > 5 && !button_long) {
        put_text("reset button: let go for the defaults\n");
        button_long = true;
    }
}
