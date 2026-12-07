import React, { useState, useRef, useEffect } from 'react';
import { Calendar as CalendarIcon, ChevronDown, ChevronLeft, ChevronRight, X } from 'lucide-react';

export interface DateRangeValue {
  startDate: string; // YYYY-MM-DD (used for filtering)
  endDate: string;   // YYYY-MM-DD (used for filtering)
  label: string;
}

interface DateFilterDropdownProps {
  value: DateRangeValue;
  onChange: (value: DateRangeValue) => void;
}

const MONTHS_EN = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];

const DAYS_EN = ['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su'];

const toLocalYMD = (date: Date): string => {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
};

// Converts YYYY-MM-DD -> dd.mm.yyyy for display
const ymdToDmy = (ymd: string): string => {
  if (!ymd) return '';
  const [y, m, d] = ymd.split('-');
  if (!y || !m || !d) return ymd;
  return `${d}.${m}.${y}`;
};

// Converts dd.mm.yyyy -> YYYY-MM-DD if valid
const dmyToYmd = (dmy: string): string | null => {
  const match = /^(\d{2})\.(\d{2})\.(\d{4})$/.exec(dmy.trim());
  if (!match) return null;
  const [, d, m, y] = match;
  const day = Number(d);
  const month = Number(m);
  const year = Number(y);
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const test = new Date(year, month - 1, day);
  if (test.getFullYear() !== year || test.getMonth() !== month - 1 || test.getDate() !== day) {
    return null;
  }
  return `${y}-${m}-${d}`;
};

export const DateFilterDropdown: React.FC<DateFilterDropdownProps> = ({ value, onChange }) => {
  const [open, setOpen] = useState(false);
  const [activeField, setActiveField] = useState<'startDate' | 'endDate'>('startDate');
  const [fromText, setFromText] = useState(() => ymdToDmy(value.startDate));
  const [toText, setToText] = useState(() => ymdToDmy(value.endDate));
  const [viewDate, setViewDate] = useState(() => new Date());

  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setFromText(ymdToDmy(value.startDate));
    setToText(ymdToDmy(value.endDate));
  }, [value.startDate, value.endDate]);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const buildLabel = (start: string, end: string): string => {
    if (!start && !end) return 'All Dates';
    if (start && end) {
      return start === end ? ymdToDmy(start) : `${ymdToDmy(start)} → ${ymdToDmy(end)}`;
    }
    if (start) return `From ${ymdToDmy(start)}`;
    return `Until ${ymdToDmy(end)}`;
  };

  const applyPreset = (preset: 'all' | 'today' | '7d' | '30d') => {
    const today = new Date();
    const todayStr = toLocalYMD(today);

    if (preset === 'all') {
      onChange({ startDate: '', endDate: '', label: 'All Dates' });
    } else if (preset === 'today') {
      onChange({ startDate: todayStr, endDate: todayStr, label: 'Today' });
    } else if (preset === '7d') {
      const past = new Date();
      past.setDate(today.getDate() - 6);
      onChange({ startDate: toLocalYMD(past), endDate: todayStr, label: 'Last 7 Days' });
    } else if (preset === '30d') {
      const past = new Date();
      past.setDate(today.getDate() - 29);
      onChange({ startDate: toLocalYMD(past), endDate: todayStr, label: 'Last 30 Days' });
    }
    setOpen(false);
  };

  const handleMaskedInput = (field: 'startDate' | 'endDate', raw: string) => {
    // Auto-insert dots as user types numbers (dd.mm.yyyy)
    const digits = raw.replace(/\D/g, '').slice(0, 8);
    let formatted = digits;
    if (digits.length > 4) {
      formatted = `${digits.slice(0, 2)}.${digits.slice(2, 4)}.${digits.slice(4)}`;
    } else if (digits.length > 2) {
      formatted = `${digits.slice(0, 2)}.${digits.slice(2)}`;
    }

    if (field === 'startDate') setFromText(formatted);
    else setToText(formatted);

    if (formatted === '') {
      const nextStart = field === 'startDate' ? '' : value.startDate;
      const nextEnd = field === 'endDate' ? '' : value.endDate;
      onChange({ startDate: nextStart, endDate: nextEnd, label: buildLabel(nextStart, nextEnd) });
      return;
    }

    const parsedYmd = dmyToYmd(formatted);
    if (parsedYmd) {
      const nextStart = field === 'startDate' ? parsedYmd : value.startDate;
      const nextEnd = field === 'endDate' ? parsedYmd : value.endDate;
      onChange({ startDate: nextStart, endDate: nextEnd, label: buildLabel(nextStart, nextEnd) });
    }
  };

  const handleDayClick = (ymd: string) => {
    let nextStart = value.startDate;
    let nextEnd = value.endDate;

    if (activeField === 'startDate') {
      nextStart = ymd;
      if (nextEnd && nextEnd < nextStart) nextEnd = ymd;
      setActiveField('endDate');
    } else {
      nextEnd = ymd;
      if (nextStart && nextEnd < nextStart) {
        nextEnd = nextStart;
        nextStart = ymd;
      }
      setActiveField('startDate');
    }

    onChange({ startDate: nextStart, endDate: nextEnd, label: buildLabel(nextStart, nextEnd) });
  };

  // Build calendar grid (Monday-first)
  const year = viewDate.getFullYear();
  const month = viewDate.getMonth();
  const firstDayOfMonth = new Date(year, month, 1);
  const startOffset = (firstDayOfMonth.getDay() + 6) % 7; // Mon=0 .. Sun=6
  const daysInMonth = new Date(year, month + 1, 0).getDate();

  const calendarCells: (string | null)[] = [];
  for (let i = 0; i < startOffset; i++) calendarCells.push(null);
  for (let d = 1; d <= daysInMonth; d++) {
    calendarCells.push(
      `${year}-${String(month + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`
    );
  }

  const hasFilter = Boolean(value.startDate || value.endDate);

  return (
    <div className="relative" ref={containerRef}>
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs border transition cursor-pointer ${
          hasFilter
            ? 'bg-cyan-950/60 border-cyan-700 text-cyan-300'
            : 'bg-slate-950 border-slate-800 text-slate-200 hover:border-slate-700'
        }`}
      >
        <CalendarIcon className="w-3.5 h-3.5 text-cyan-400" />
        <span>{value.label}</span>
        {hasFilter ? (
          <span
            onClick={(e) => {
              e.stopPropagation();
              applyPreset('all');
            }}
            className="hover:text-white ml-0.5"
            title="Clear date filter"
          >
            <X className="w-3.5 h-3.5" />
          </span>
        ) : (
          <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
        )}
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-72 bg-slate-900 border border-slate-800 rounded-xl shadow-2xl p-3 z-50 space-y-3">
          {/* Quick Presets */}
          <div>
            <p className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold mb-1.5">
              Quick Ranges
            </p>
            <div className="grid grid-cols-2 gap-1.5 text-xs">
              <button
                type="button"
                onClick={() => applyPreset('today')}
                className="px-2.5 py-1.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 text-left border border-slate-800 cursor-pointer"
              >
                Today
              </button>
              <button
                type="button"
                onClick={() => applyPreset('7d')}
                className="px-2.5 py-1.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 text-left border border-slate-800 cursor-pointer"
              >
                Last 7 Days
              </button>
              <button
                type="button"
                onClick={() => applyPreset('30d')}
                className="px-2.5 py-1.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 text-left border border-slate-800 cursor-pointer"
              >
                Last 30 Days
              </button>
              <button
                type="button"
                onClick={() => applyPreset('all')}
                className="px-2.5 py-1.5 rounded bg-slate-950 hover:bg-slate-800 text-slate-200 text-left border border-slate-800 cursor-pointer"
              >
                All Time
              </button>
            </div>
          </div>

          {/* English dd.mm.yyyy Inputs */}
          <div className="border-t border-slate-800 pt-2.5 space-y-2">
            <p className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
              Custom Date or Range
            </p>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">From</label>
                <input
                  type="text"
                  inputMode="numeric"
                  placeholder="dd.mm.yyyy"
                  value={fromText}
                  onFocus={() => setActiveField('startDate')}
                  onChange={(e) => handleMaskedInput('startDate', e.target.value)}
                  className={`w-full bg-slate-950 border rounded-lg px-2.5 py-1.5 text-slate-200 placeholder:text-slate-600 focus:outline-none ${
                    activeField === 'startDate' ? 'border-cyan-500' : 'border-slate-800'
                  }`}
                />
              </div>
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">To</label>
                <input
                  type="text"
                  inputMode="numeric"
                  placeholder="dd.mm.yyyy"
                  value={toText}
                  onFocus={() => setActiveField('endDate')}
                  onChange={(e) => handleMaskedInput('endDate', e.target.value)}
                  className={`w-full bg-slate-950 border rounded-lg px-2.5 py-1.5 text-slate-200 placeholder:text-slate-600 focus:outline-none ${
                    activeField === 'endDate' ? 'border-cyan-500' : 'border-slate-800'
                  }`}
                />
              </div>
            </div>
          </div>

          {/* Interactive English Calendar Grid */}
          <div className="border-t border-slate-800 pt-2.5">
            <div className="flex items-center justify-between mb-2">
              <button
                type="button"
                onClick={() => setViewDate(new Date(year, month - 1, 1))}
                className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="text-xs font-semibold text-slate-200">
                {MONTHS_EN[month]} {year}
              </span>
              <button
                type="button"
                onClick={() => setViewDate(new Date(year, month + 1, 1))}
                className="p-1 text-slate-400 hover:text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-7 text-center text-[10px] text-slate-500 font-medium mb-1">
              {DAYS_EN.map((d) => (
                <div key={d}>{d}</div>
              ))}
            </div>

            <div className="grid grid-cols-7 gap-0.5 text-center text-[11px]">
              {calendarCells.map((ymd, idx) => {
                if (!ymd) return <div key={`empty-${idx}`} />;
                const dayNum = Number(ymd.split('-')[2]);
                const isSelected = ymd === value.startDate || ymd === value.endDate;
                const isInRange =
                  Boolean(value.startDate && value.endDate) &&
                  ymd > value.startDate &&
                  ymd < value.endDate;

                return (
                  <button
                    key={ymd}
                    type="button"
                    onClick={() => handleDayClick(ymd)}
                    className={`py-1 rounded transition cursor-pointer ${
                      isSelected
                        ? 'bg-cyan-500 text-slate-950 font-bold'
                        : isInRange
                        ? 'bg-cyan-950/70 text-cyan-300'
                        : 'text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    {dayNum}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default DateFilterDropdown;