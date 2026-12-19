'use strict';

const fs = require('fs');
const path = require('path');

const REPORT_REASONS = ['Fake gender', 'Harassment / Spam', 'Creep / Inappropriate'];

function formatKeys(tsMs, tzOffsetHours) {
  const shifted = new Date(tsMs + tzOffsetHours * 3600 * 1000);
  const y = shifted.getUTCFullYear();
  const m = String(shifted.getUTCMonth() + 1).padStart(2, '0');
  const d = String(shifted.getUTCDate()).padStart(2, '0');
  const h = String(shifted.getUTCHours()).padStart(2, '0');
  return {
    dayKey: `${y}-${m}-${d}`,
    hourKey: `${y}-${m}-${d}T${h}`
  };
}

class StatsStore {
  constructor(opts = {}) {
    this.dataDir = opts.dataDir || path.join(__dirname, 'data');
    this.tzOffsetHours = Number.isFinite(opts.tzOffsetHours) ? opts.tzOffsetHours : 6; // Default: Asia/Dhaka (+6)
    this.flushIntervalMs = opts.flushIntervalMs || 10_000;
    this.readOnlyWarned = false;

    const { dayKey, hourKey } = formatKeys(Date.now(), this.tzOffsetHours);
    this.currentDay = dayKey;
    this.currentHour = hourKey;

    this.totals = {
      totalVisits: 0,
      totalMatches: 0,
      totalMessages: 0,
      totalSparks: 0,
      totalReports: 0,
      totalBans: 0,
      peakAllTime: 0,
      totalChatSec: 0,
      endedChats: 0
    };

    this.reportReasons = {};
    for (const r of REPORT_REASONS) this.reportReasons[r] = 0;

    this.daily = new Map();
    this.hourly = new Map();

    // RAM-only daily unique hashed IPs — NEVER written to disk, cleared at local midnight
    this.seenDailyHashes = new Set();

    this.dirty = false;
    this.engine = 'memory';
    this.jsonPath = path.join(this.dataDir, 'nightnote-stats.json');

    this._initStorage();
    this._ensureBucket(this.currentDay, this.currentHour);

    this._timer = setInterval(() => {
      try {
        this.flush();
      } catch (err) {
        if (!this.readOnlyWarned) {
          this.readOnlyWarned = true;
          console.warn('[WARN] Stats flush skipped (storage unavailable):', err && err.message ? err.message : err);
        }
      }
    }, this.flushIntervalMs);
    if (this._timer.unref) this._timer.unref();
  }

  _initStorage() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      this._loadFromJson();
      const probe = this.jsonPath + '.probe';
      fs.writeFileSync(probe, 'ok', 'utf8');
      fs.unlinkSync(probe);
      this.engine = 'json';
    } catch (_) {
      this.engine = 'memory';
      console.warn('[WARN] Data directory is not writable — stats will stay in RAM until restart.');
    }
  }

  _loadFromJson() {
    try {
      if (!fs.existsSync(this.jsonPath)) return;
      const raw = JSON.parse(fs.readFileSync(this.jsonPath, 'utf8'));
      if (raw && raw.totals) {
        for (const k of Object.keys(this.totals)) {
          if (Number.isFinite(raw.totals[k])) this.totals[k] = raw.totals[k];
        }
      }
      if (raw && raw.reportReasons) {
        for (const [k, v] of Object.entries(raw.reportReasons)) {
          if (Number.isFinite(v)) this.reportReasons[k] = v;
        }
      }
      if (raw && raw.daily && typeof raw.daily === 'object') {
        for (const [k, v] of Object.entries(raw.daily)) {
          this.daily.set(k, {
            visits: Number(v.visits) || 0,
            uniqueVisitors: Number(v.uniqueVisitors) || 0,
            matches: Number(v.matches) || 0,
            messages: Number(v.messages) || 0,
            sparks: Number(v.sparks) || 0,
            reports: Number(v.reports) || 0,
            bans: Number(v.bans) || 0,
            peakOnline: Number(v.peakOnline) || 0
          });
        }
      }
      if (raw && raw.hourly && typeof raw.hourly === 'object') {
        for (const [k, v] of Object.entries(raw.hourly)) {
          this.hourly.set(k, {
            visits: Number(v.visits) || 0,
            matches: Number(v.matches) || 0,
            messages: Number(v.messages) || 0,
            peakOnline: Number(v.peakOnline) || 0
          });
        }
      }
    } catch (_) {}
  }

  _ensureBucket(dayKey, hourKey) {
    if (dayKey !== this.currentDay) {
      this.currentDay = dayKey;
      this.seenDailyHashes.clear();
    }
    this.currentHour = hourKey;

    let d = this.daily.get(dayKey);
    if (!d) {
      d = {
        visits: 0,
        uniqueVisitors: 0,
        matches: 0,
        messages: 0,
        sparks: 0,
        reports: 0,
        bans: 0,
        peakOnline: 0
      };
      this.daily.set(dayKey, d);
    }

    let h = this.hourly.get(hourKey);
    if (!h) {
      h = { visits: 0, matches: 0, messages: 0, peakOnline: 0 };
      this.hourly.set(hourKey, h);
    }
    return { d, h };
  }

  _touchNow() {
    const { dayKey, hourKey } = formatKeys(Date.now(), this.tzOffsetHours);
    return this._ensureBucket(dayKey, hourKey);
  }

  _pruneOldBuckets() {
    if (this.daily.size > 90) {
      const sorted = Array.from(this.daily.keys()).sort();
      while (sorted.length > 90) this.daily.delete(sorted.shift());
    }
    if (this.hourly.size > 72) {
      const sorted = Array.from(this.hourly.keys()).sort();
      while (sorted.length > 72) this.hourly.delete(sorted.shift());
    }
  }

  recordVisit(clientHash) {
    const { d, h } = this._touchNow();
    this.totals.totalVisits += 1;
    d.visits += 1;
    h.visits += 1;

    if (clientHash && !this.seenDailyHashes.has(clientHash)) {
      if (this.seenDailyHashes.size < 250_000) {
        this.seenDailyHashes.add(clientHash);
      }
      d.uniqueVisitors += 1;
    }
    this.dirty = true;
  }

  observeOnline(count) {
    const { d, h } = this._touchNow();
    if (count > this.totals.peakAllTime) {
      this.totals.peakAllTime = count;
      this.dirty = true;
    }
    if (count > d.peakOnline) {
      d.peakOnline = count;
      this.dirty = true;
    }
    if (count > h.peakOnline) {
      h.peakOnline = count;
      this.dirty = true;
    }
  }

  recordMatch() {
    const { d, h } = this._touchNow();
    this.totals.totalMatches += 1;
    d.matches += 1;
    h.matches += 1;
    this.dirty = true;
  }

  recordMessage() {
    const { d, h } = this._touchNow();
    this.totals.totalMessages += 1;
    d.messages += 1;
    h.messages += 1;
    this.dirty = true;
  }

  recordSpark() {
    const { d } = this._touchNow();
    this.totals.totalSparks += 1;
    d.sparks += 1;
    this.dirty = true;
  }

  recordReport(reason) {
    const { d } = this._touchNow();
    this.totals.totalReports += 1;
    d.reports += 1;
    const key = REPORT_REASONS.includes(reason) ? reason : 'Fake gender';
    this.reportReasons[key] = (this.reportReasons[key] || 0) + 1;
    this.dirty = true;
  }

  recordBan() {
    const { d } = this._touchNow();
    this.totals.totalBans += 1;
    d.bans += 1;
    this.dirty = true;
  }

  recordChatEnded(durationSec) {
    if (!Number.isFinite(durationSec) || durationSec < 0) return;
    this.totals.totalChatSec += Math.round(durationSec);
    this.totals.endedChats += 1;
    this.dirty = true;
  }

  flush() {
    if (!this.dirty) return;
    this._pruneOldBuckets();

    if (this.engine === 'memory') {
      this.dirty = false;
      return;
    }

    const payload = {
      updatedAt: new Date().toISOString(),
      totals: this.totals,
      reportReasons: this.reportReasons,
      daily: Object.fromEntries(this.daily.entries()),
      hourly: Object.fromEntries(this.hourly.entries())
    };
    const tmp = this.jsonPath + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(payload), 'utf8');
    fs.renameSync(tmp, this.jsonPath);
    this.dirty = false;
  }

  close() {
    clearInterval(this._timer);
    try { this.flush(); } catch (_) {}
  }

  getSnapshot() {
    const now = Date.now();
    const { dayKey } = formatKeys(now, this.tzOffsetHours);
    const today = this.daily.get(dayKey) || {
      visits: 0,
      uniqueVisitors: 0,
      matches: 0,
      messages: 0,
      sparks: 0,
      reports: 0,
      bans: 0,
      peakOnline: 0
    };

    const hourlySeries = [];
    for (let i = 23; i >= 0; i--) {
      const { hourKey } = formatKeys(now - i * 3600 * 1000, this.tzOffsetHours);
      const bucket = this.hourly.get(hourKey) || { visits: 0, matches: 0, messages: 0, peakOnline: 0 };
      hourlySeries.push({
        hour: hourKey.slice(11, 13) + ':00',
        key: hourKey,
        visits: bucket.visits,
        matches: bucket.matches,
        messages: bucket.messages,
        peakOnline: bucket.peakOnline
      });
    }

    const dailySeries = [];
    for (let i = 29; i >= 0; i--) {
      const { dayKey: dk } = formatKeys(now - i * 86400 * 1000, this.tzOffsetHours);
      const bucket = this.daily.get(dk) || {
        visits: 0, uniqueVisitors: 0, matches: 0, messages: 0, sparks: 0, reports: 0, bans: 0, peakOnline: 0
      };
      dailySeries.push({
        day: dk,
        label: dk.slice(5),
        visits: bucket.visits,
        uniqueVisitors: bucket.uniqueVisitors,
        matches: bucket.matches,
        messages: bucket.messages,
        sparks: bucket.sparks,
        reports: bucket.reports,
        bans: bucket.bans,
        peakOnline: bucket.peakOnline
      });
    }

    const avgChatSec = this.totals.endedChats > 0
      ? Math.round(this.totals.totalChatSec / this.totals.endedChats)
      : 0;

    return {
      engine: this.engine,
      tzOffsetHours: this.tzOffsetHours,
      todayKey: dayKey,
      today,
      totals: {
        ...this.totals,
        avgChatSec
      },
      reportReasons: { ...this.reportReasons },
      hourly: hourlySeries,
      daily: dailySeries
    };
  }
}

module.exports = { StatsStore };
