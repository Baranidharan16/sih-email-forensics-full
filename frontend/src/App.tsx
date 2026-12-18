import AgentFirewall from "./pages/AgentFirewall";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import Layout from "./components/Layout";
import DashboardPage from "./pages/DashboardPage";
import UploadPage from "./pages/UploadPage";
import HistoryPage from "./pages/HistoryPage";
import InvestigationDetailPage from "./pages/InvestigationDetailPage";
import AlertsPage from "./pages/AlertsPage";
import EvidenceVaultPage from "./pages/EvidenceVaultPage";
import IntegrityLedgerPage from "./pages/IntegrityLedgerPage";
import { CampaignsPage } from "./pages/CampaignsPage";
import { PerformancePage } from "./pages/PerformancePage";
import { PrivacyPage } from "./pages/PrivacyPage";
import ImageForensicsPage from "./pages/ImageForensicsPage";
import SOCConfigPage from "./pages/SOCConfigPage";
import AttackLabPage from "./pages/AttackLabPage";
import CommandCentrePage from "./pages/CommandCentrePage";
import AutomationStudioPage from "./pages/AutomationStudioPage";
import SmartInboxPage from "./pages/SmartInboxPage";
import FileWebFirewallPage from "./pages/FileWebFirewallPage";
import ThreatIntelligencePage from "./pages/ThreatIntelligencePage";
import HumanApprovalCentrePage from "./pages/HumanApprovalCentrePage";
import AgentPermissionsPage from "./pages/AgentPermissionsPage";
import ForensicActivityLogsPage from "./pages/ForensicActivityLogsPage";
import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import ProfilePage from "./pages/ProfilePage";
import ProtectedRoute from "./components/ProtectedRoute";
import { ForgotPasswordPage, ResetPasswordPage } from "./pages/PasswordResetPages";
import { PublicPrivacyPolicyPage, TermsPage } from "./pages/PublicLegalPages";
import { ChatProvider } from "./context/ChatContext";
import { AuthProvider } from "./context/AuthContext";
import EntryAnimation from "./components/EntryAnimation";

export default function App() {
  return (
    <>
      <EntryAnimation />
      <BrowserRouter>
      <AuthProvider>
        <ChatProvider>
          <Routes>
            {/* Public Authentication Routes */}
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            {/* Public legal pages (linked from the Google OAuth consent screen) */}
            <Route path="/privacy-policy" element={<PublicPrivacyPolicyPage />} />
            <Route path="/terms" element={<TermsPage />} />

            {/* Protected MailShield Workspaces */}
            <Route element={<ProtectedRoute />}>
              <Route element={<Layout />}>
                {/* Core */}
                <Route path="/" element={<DashboardPage />} />
                <Route path="/dashboard" element={<DashboardPage />} />
                <Route path="/upload" element={<UploadPage />} />
                <Route path="/history" element={<HistoryPage />} />
                <Route path="/case-history" element={<HistoryPage />} />
                <Route path="/investigations" element={<HistoryPage />} />
                <Route path="/investigations/:id" element={<InvestigationDetailPage />} />

                {/* SOC Threat Center */}
                <Route path="/alerts" element={<AlertsPage />} />
                <Route path="/soc" element={<AlertsPage />} />
                <Route path="/soc/config" element={<SOCConfigPage />} />
                <Route path="/agents" element={<AgentFirewall />} />
                <Route path="/command-centre" element={<CommandCentrePage />} />
                <Route path="/automation-studio" element={<AutomationStudioPage />} />
                <Route path="/smart-inbox" element={<SmartInboxPage />} />
                <Route path="/file-web-firewall" element={<FileWebFirewallPage />} />
                <Route path="/threat-intelligence" element={<ThreatIntelligencePage />} />
                <Route path="/approvals" element={<HumanApprovalCentrePage />} />
                <Route path="/agent-permissions" element={<AgentPermissionsPage />} />
                <Route path="/forensic-logs" element={<ForensicActivityLogsPage />} />
                <Route path="/campaigns" element={<CampaignsPage />} />
                <Route path="/attack-lab" element={<AttackLabPage />} />

                {/* Evidence & Forensics */}
                <Route path="/evidence" element={<EvidenceVaultPage />} />
                <Route path="/evidence-vault" element={<EvidenceVaultPage />} />
                <Route path="/image-forensics" element={<ImageForensicsPage />} />
                <Route path="/ledger" element={<IntegrityLedgerPage />} />
                <Route path="/privacy" element={<PrivacyPage />} />

                {/* User Profile & System Telemetry */}
                <Route path="/profile" element={<ProfilePage />} />
                <Route path="/system/performance" element={<PerformancePage />} />
                <Route path="/performance" element={<PerformancePage />} />
                <Route path="/reports" element={<HistoryPage />} />
                <Route path="/settings" element={<ProfilePage />} />

                {/* Fallback Catch-All */}
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Route>
            </Route>
          </Routes>
        </ChatProvider>
      </AuthProvider>
    </BrowserRouter>
    </>
  );
}
