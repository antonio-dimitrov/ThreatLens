import axios from 'axios';
import api from './client';
import type { AdminScanDetailDto, ScanDetailDto } from '../types/threatlens';

export async function createComparedScan(target: string): Promise<ScanDetailDto> {
  const res = await api.post<ScanDetailDto>('/scans/compare', { target });
  return res.data;
}

export async function compareExistingScan(
  scanId: number,
  refresh = false
): Promise<ScanDetailDto> {
  const res = await api.post<ScanDetailDto>(`/scans/${scanId}/compare`, null, {
    params: refresh ? { refresh: true } : undefined,
  });
  return res.data;
}

export async function compareAdminScan(
  scanId: number,
  refresh = false
): Promise<AdminScanDetailDto> {
  const res = await api.post<AdminScanDetailDto>(`/admin/scans/${scanId}/compare`, null, {
    params: refresh ? { refresh: true } : undefined,
  });
  return res.data;
}

export function extractApiErrorMessage(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err)) {
    const data: unknown = err.response?.data;
    if (typeof data === 'string' && data.trim().length > 0) {
      return data;
    }
    if (data && typeof data === 'object') {
      const record = data as Record<string, unknown>;
      if (typeof record.title === 'string' && record.title.trim().length > 0) {
        return record.title;
      }
      if (typeof record.message === 'string' && record.message.trim().length > 0) {
        return record.message;
      }
    }
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}
