import type { ComparisonReportDto, OtxScanDto } from './comparison';

export interface DomainScanDto {
  registrar?: string | null;
  tld?: string | null;
  creationDateUtc?: string | null;
}

export interface IpScanDto {
  country?: string | null;
  asOwner?: string | null;
  asn?: number | null;
  network?: string | null;
}

export interface ScanResponseDto {
  id: number;
  target: string;
  targetType: 'Domain' | 'IpAddress' | string;
  createdAt: string;
  reputation?: number | null;
  maliciousDetections?: number | null;
  suspiciousDetections?: number | null;
  harmlessDetections?: number | null;
  undetectedDetections?: number | null;
}

export interface ScanDetailDto extends ScanResponseDto {
  domain?: DomainScanDto | null;
  ip?: IpScanDto | null;
  otx?: OtxScanDto | null;
  comparisonReport?: ComparisonReportDto | null;
}

export interface AdminScanDto extends ScanResponseDto {
  userId: string;
  userEmail?: string | null;
}

export interface AdminScanDetailDto extends ScanDetailDto {
  userId: string;
  userEmail?: string | null;
}

export interface AuthResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
}

export interface UserDto {
  id: string;
  email: string;
  roles: string[];
  profilePictureUrl?: string;
}