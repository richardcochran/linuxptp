/**
 * @file popcorn_filter.c
 * @brief Implements popcorn spike filter for offset filtering
 * @note Copyright (C) 2026 Muhammad Adil Ghaffar <muhammad.adil.ghaffar@est.tech>
 * @note SPDX-License-Identifier: GPL-2.0+
 */
#include <math.h>
#include <stdlib.h>
#include <time.h>

#include "popcorn_filter.h"
#include "print.h"

#define OFFSET_WINDOW_SZ 8
#define NS_PER_SEC 1000000000LL

struct popcorn_filter {
	int64_t last_offset;
	struct timespec last_offset_ts;
	double offset_jitter;
	int64_t offset_buffer[OFFSET_WINDOW_SZ];
	int offset_hist_cnt;
	int offset_hist_idx;
	int consecutive_rejects;
	int spike_gate;
	int min_jitter;
	int max_consecutive_rejects;
};

static double popcorn_offset_jitter(struct popcorn_filter *pf)
{
	int i;
	double mean_offset = 0.0, variance = 0.0;

	for (i = 0; i < pf->offset_hist_cnt; i++)
		mean_offset += (double)pf->offset_buffer[i];
	mean_offset /= pf->offset_hist_cnt;

	for (i = 0; i < pf->offset_hist_cnt; i++) {
		double offset_delta = (double)pf->offset_buffer[i] - mean_offset;
		variance += offset_delta * offset_delta;
	}

	return sqrt(variance / pf->offset_hist_cnt);
}

struct popcorn_filter *popcorn_filter_create(int spike_gate, int min_jitter,
					     int max_consecutive_rejects)
{
	struct popcorn_filter *pf;
	pf = calloc(1, sizeof(*pf));
	if (!pf) {
		return NULL;
	}

	pf->spike_gate = spike_gate;
	pf->min_jitter = min_jitter;
	pf->max_consecutive_rejects = max_consecutive_rejects;

	return pf;
}

void popcorn_filter_destroy(struct popcorn_filter *pf)
{
	free(pf);
}

void popcorn_filter_reset(struct popcorn_filter *pf)
{
	if (!pf) {
		return;
	}

	pf->last_offset = 0;
	pf->last_offset_ts = (struct timespec){ 0, 0 };
	pf->offset_jitter = 0.0;
	pf->offset_hist_cnt = 0;
	pf->offset_hist_idx = 0;
	pf->consecutive_rejects = 0;
}

int popcorn_filter_sample(struct popcorn_filter *pf, enum servo_state state,
			  int log_sync_interval, int64_t offset)
{
	struct timespec now;
	int skip_offset = 0;

	clock_gettime(CLOCK_MONOTONIC, &now);

	/*
	 * Check for spike once the window is full and the servo is locked.
	 * A max_consecutive_rejects of 0 disables suppression entirely, so
	 * skip detection and accept every sample without a notice or flush.
	 */
	if (pf->max_consecutive_rejects > 0 &&
	    pf->offset_hist_cnt >= OFFSET_WINDOW_SZ &&
	    (state == SERVO_LOCKED || state == SERVO_LOCKED_STABLE)) {
		double delta = fabs((double)(offset - pf->last_offset));
		double jitter = pf->offset_jitter;
		double threshold;

		/* Use minimum jitter floor to avoid false spikes when jitter is 0 */
		jitter = fmax(jitter, pf->min_jitter);
		threshold = pf->spike_gate * jitter;

		/* dt: elapsed time since last offset, in nanoseconds */
		int64_t dt_sec = now.tv_sec - pf->last_offset_ts.tv_sec;
		int64_t dt_nsec = now.tv_nsec - pf->last_offset_ts.tv_nsec;
		double dt = (double)(dt_sec * NS_PER_SEC + dt_nsec);
		/* window_ns: spike detection window, in nanoseconds */
		double window_ns =
			2.0 * pow(2.0, log_sync_interval) * NS_PER_SEC;

		if (delta > threshold && dt < window_ns) {
			skip_offset = 1;
		}
	}

	if (skip_offset) {
		pf->consecutive_rejects++;
		if (pf->consecutive_rejects >= pf->max_consecutive_rejects) {
			/*
			 * Too many consecutive rejections -- likely a sustained
			 * offset shift rather than isolated spikes.  Reset the
			 * history and accept this sample so the servo can track
			 * the new regime.
			 */
			pr_notice("popcorn filter: %d consecutive spikes, "
				  "accepting latest sample as new offset regime",
				  pf->consecutive_rejects);
			pf->offset_hist_cnt = 0;
			pf->offset_hist_idx = 0;
			pf->consecutive_rejects = 0;
			/* fall through to accept sample */
		} else {
			/* Update timestamp so dt is measured from this sample */
			pf->last_offset_ts = now;
			return 1; /* Spike detected, sample rejected */
		}
	} else {
		pf->consecutive_rejects = 0;
	}

	/* Update offset history with accepted sample */
	pf->offset_buffer[pf->offset_hist_idx] = offset;
	pf->offset_hist_idx = (pf->offset_hist_idx + 1) % OFFSET_WINDOW_SZ;

	if (pf->offset_hist_cnt < OFFSET_WINDOW_SZ)
		pf->offset_hist_cnt++;

	if (pf->offset_hist_cnt >= 2) {
		pf->offset_jitter = popcorn_offset_jitter(pf);
	}

	pf->last_offset = offset;
	pf->last_offset_ts = now;
	return 0; /* Sample accepted */
}
