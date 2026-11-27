import axios from "axios";

function getBaseUrl(): string {
  // If explicitly configured (e.g. deployed backend URL on Render/Railway)
  if (process.env.NEXT_PUBLIC_API_URL) {
    let url = process.env.NEXT_PUBLIC_API_URL.trim().replace(/\/+$/, "");
    if (!url.endsWith("/api") && !url.includes("/api/")) {
      url = `${url}/api`;
    }
    return url;
  }

  // If running in browser:
  if (typeof window !== "undefined") {
    // If running locally, connect directly to FastAPI port 8000
    if (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1") {
      return "http://127.0.0.1:8000/api";
    }
    // If deployed on Vercel or other host without NEXT_PUBLIC_API_URL set:
    // Fall back to relative /api (proxied by next.config.mjs rewrites)
    return "/api";
  }

  return "http://127.0.0.1:8000/api";
}

const API_BASE_URL = getBaseUrl();

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 60000,
});

// Response interceptor to give clear, human-readable diagnostics on 404 or connection failures
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (!error.response) {
      error.message = `Cannot reach backend server. If running locally, ensure your Python FastAPI server is running with 'uvicorn app.main:app --port 8000'. If deployed on Vercel, configure NEXT_PUBLIC_API_URL with your live backend URL.`;
    } else if (error.response.status === 404) {
      const serverDetail = error.response.data?.detail;
      if (serverDetail && serverDetail !== "Not Found") {
        error.message = serverDetail;
      } else {
        error.message = `Backend endpoint not found (404). The Python FastAPI backend service is not running or NEXT_PUBLIC_API_URL is missing in environment variables.`;
      }
    }
    return Promise.reject(error);
  }
);

export interface UploadResponse {
  scan_id: string;
  file_name: string;
  file_size: number;
  file_extension: string;
  sha256_hash: string;
  md5_hash: string;
  detected_file_type: string;
  message: string;
}

export interface Finding {
  id?: string;
  engine_name: string;
  finding_type: string;
  severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  description: string;
  technical_details?: string;
}

export interface ScanReport {
  id: string;
  file_name: string;
  file_extension: string;
  file_size: number;
  sha256_hash: string;
  md5_hash: string;
  detected_file_type: string;
  integrity_status: string;
  malware_status: string;
  authenticity_status: string;
  reputation_status: string;
  risk_score: number;
  overall_status: "LOW RISK" | "MODERATE RISK" | "HIGH RISK" | "CRITICAL RISK";
  scan_timestamp: string;
  summary?: string;
  explanation?: string;
  recommendations: string[];
  limitations: string[];
  findings: Finding[];
  technical_details?: {
    pe_details?: any;
    archive_details?: any;
    yara_details?: any;
    clamav_details?: any;
    virustotal_details?: any;
    file_meta?: any;
    score_breakdown?: Array<{ factor: string; impact: string; severity: string }>;
  };
}

export interface DashboardStats {
  total_scanned: number;
  safe_files: number;
  suspicious_files: number;
  threats_detected: number;
  activity_7days: Array<{
    date: string;
    scans: number;
    threats: number;
    safe: number;
  }>;
  distribution: {
    safe: number;
    suspicious: number;
    malicious: number;
    corrupted: number;
  };
  recent_scans: Array<{
    id: string;
    file_name: string;
    detected_file_type: string;
    file_size: number;
    scan_timestamp: string;
    overall_status: string;
    integrity_status: string;
    risk_score: number;
  }>;
}

export const api = {
  uploadFile: async (file: File, onProgress?: (percent: number) => void): Promise<UploadResponse> => {
    const formData = new FormData();
    formData.append("file", file);

    const response = await apiClient.post<UploadResponse>("/scan/upload", formData, {
      headers: { "Content-Type": "multipart/form-data" },
      onUploadProgress: (progressEvent) => {
        if (progressEvent.total && onProgress) {
          const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
          onProgress(percent);
        }
      },
    });
    return response.data;
  },

  analyzeFile: async (scanId: string, consentVirusTotal: boolean = false): Promise<ScanReport> => {
    const response = await apiClient.post<ScanReport>(`/scan/analyze/${scanId}`, {
      consent_virustotal: consentVirusTotal,
    });
    return response.data;
  },

  getScanReport: async (scanId: string): Promise<ScanReport> => {
    const response = await apiClient.get<ScanReport>(`/scan/${scanId}`);
    return response.data;
  },

  getDashboardStats: async (): Promise<DashboardStats> => {
    const response = await apiClient.get<DashboardStats>("/dashboard/stats");
    return response.data;
  },

  getScanHistory: async (params?: {
    search?: string;
    status?: string;
    extension?: string;
    sort_by?: string;
    order?: string;
    limit?: number;
    offset?: number;
  }): Promise<any[]> => {
    const response = await apiClient.get("/scan/history/list", { params });
    return response.data;
  },

  deleteScan: async (scanId: string): Promise<{ message: string }> => {
    const response = await apiClient.delete(`/scan/${scanId}`);
    return response.data;
  },

  clearHistory: async (): Promise<{ message: string }> => {
    const response = await apiClient.delete("/scan/history/clear");
    return response.data;
  },

  getThreatIntel: async (): Promise<any> => {
    const response = await apiClient.get("/threats/intel");
    return response.data;
  },

  getSecuritySettings: async (): Promise<any> => {
    const response = await apiClient.get("/settings");
    return response.data;
  },

  updateSecuritySettings: async (data: any): Promise<any> => {
    const response = await apiClient.post("/settings", data);
    return response.data;
  },

  getEnginesStatus: async (): Promise<any> => {
    const response = await apiClient.get("/engines/status");
    return response.data;
  },

  getPdfUrl: (scanId: string): string => {
    return `${API_BASE_URL}/scan/${scanId}/report/pdf`;
  },
};
