import React from 'react';
import { ShieldCheck, AlertOctagon, X, Lock, CheckCircle2 } from 'lucide-react';

interface EthicalNoticeModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const EthicalNoticeModal: React.FC<EthicalNoticeModalProps> = ({
  isOpen,
  onClose,
}) => {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="w-full max-w-2xl bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="bg-slate-950 px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-amber-500/20 text-amber-400 border border-amber-500/30">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">Ethical Use & Security Policy</h3>
              <p className="text-xs text-slate-400">CODSOFT Cybersecurity Educational Guidelines</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-4 text-xs text-slate-300 leading-relaxed">
          <div className="p-4 rounded-xl bg-amber-950/20 border border-amber-800/40 text-amber-200 flex gap-3">
            <AlertOctagon className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong className="block font-semibold mb-1 text-amber-300">Authorized Testing Mandate:</strong>
              NetSentry is engineered strictly for authorized network diagnostics, academic research, and defensive cybersecurity training. Packet sniffing on networks without explicit administrative authorization is illegal under computer crime legislation.
            </div>
          </div>

          <div className="space-y-2">
            <h4 className="font-semibold text-slate-200 uppercase tracking-wider text-[11px]">Key Compliance Directives:</h4>
            <ul className="space-y-2">
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span><strong>Controlled Lab Boundaries:</strong> Only sniff traffic generated on your local loopback (127.0.0.1) or virtual host-only test subnets.</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span><strong>Data Privacy Protection:</strong> Do not capture or persist sensitive third-party payloads, credentials, or PII.</span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span><strong>Defense & Forensics Focus:</strong> Designed to identify vulnerabilities (such as plaintext transmission or port scan reconnaissance) so they can be mitigated using modern cryptographic standards (TLS 1.3, SSH, VPN).</span>
              </li>
            </ul>
          </div>
        </div>

        {/* Footer */}
        <div className="bg-slate-950 px-6 py-3 border-t border-slate-800 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs transition-colors"
          >
            I Understand & Acknowledge
          </button>
        </div>
      </div>
    </div>
  );
};
