/* The device's configuration plus the server side that the unit tests play. */
#ifndef LATCHET_MCU_TEST_CONFIG_H
#define LATCHET_MCU_TEST_CONFIG_H

#include "../mcu_mbedtls_config.h"

#define MBEDTLS_SSL_SRV_C

/* So that the played gateway can send a record the device must refuse. */
#undef MBEDTLS_SSL_OUT_CONTENT_LEN
#define MBEDTLS_SSL_OUT_CONTENT_LEN 16384

#endif
