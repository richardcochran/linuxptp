/**
 * @file popcorn_filter.h
 * @brief Implements popcorn spike filter for offset measurements.
 * @note Copyright (C) 2026 Muhammad Adil Ghaffar <muhammad.adil.ghaffar@est.tech>
 * @note SPDX-License-Identifier: GPL-2.0+
 */
#ifndef HAVE_POPCORN_FILTER_H
#define HAVE_POPCORN_FILTER_H

#include <stdint.h>

#include "servo.h"

struct popcorn_filter;

/**
 * Create a new instance of a popcorn filter.
 * @param spike_gate              The spike gate multiplier for jitter
 *                                threshold.
 * @param min_jitter              The minimum jitter floor in nanoseconds.
 * @param max_consecutive_rejects The maximum consecutive rejects.
 * @return A pointer to a new popcorn filter on success, NULL otherwise.
 */
struct popcorn_filter *popcorn_filter_create(int spike_gate, int min_jitter,
					     int max_consecutive_rejects);

/**
 * Destroy an instance of a popcorn filter.
 * @param pf Pointer to a filter obtained via @ref popcorn_filter_create().
 */
void popcorn_filter_destroy(struct popcorn_filter *pf);

/**
 * Reset the offset history of a popcorn filter.
 *
 * Discards the accumulated offset window and jitter estimate so the
 * filter re-arms only after a fresh window has been collected.  Call
 * this whenever the servo is stepped or reset, as the pre-step offsets
 * are no longer representative of the current regime.
 * @param pf Pointer to a filter obtained via @ref popcorn_filter_create().
 */
void popcorn_filter_reset(struct popcorn_filter *pf);

/**
 * Process offset sample through popcorn spike filter.
 * @param pf                Pointer to a filter obtained via @ref popcorn_filter_create().
 * @param state             Current servo state.
 * @param log_sync_interval Log base 2 of the sync interval in seconds.
 * @param offset            Current offset value in nanoseconds.
 * @return 0 if sample accepted, 1 if spike detected and suppressed.
 */
int popcorn_filter_sample(struct popcorn_filter *pf,
			  enum servo_state state,
			  int log_sync_interval,
			  int64_t offset);

#endif
