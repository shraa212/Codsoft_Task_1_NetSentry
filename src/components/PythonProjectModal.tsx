import React, { useState } from 'react';
import { PYTHON_PROJECT_FILES } from '../data/pythonProjectFiles';
import { 
  X, 
  Copy, 
  Check, 
  Download, 
  FileCode2, 
  Terminal, 
  CheckCircle2, 
  ExternalLink,
  Layers,
  FileSpreadsheet,
  FolderDown
} from 'lucide-react';
import { downloadBlob } from '../utils/pcapExporter';

interface PythonProjectModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const PythonProjectModal: React.FC<PythonProjectModalProps> = ({
  isOpen,
  onClose,
}) => {
  const [activeFile, setActiveFile] = useState<string>('netsentry.py');
  const [copied, setCopied] = useState<boolean>(false);

  if (!isOpen) return null;

  const currentFile = PYTHON_PROJECT_FILES[activeFile];

  const handleCopy = () => {
    if (!currentFile) return;
    navigator.clipboard.writeText(currentFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadSingle = () => {
    if (!currentFile) return;
    const blob = new Blob([currentFile.content], { type: 'text/plain;charset=utf-8;' });
    downloadBlob(blob, currentFile.filename);
  };

  const handleDownloadAll = () => {
    Object.values(PYTHON_PROJECT_FILES).forEach((file, index) => {
      setTimeout(() => {
        const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8;' });
        downloadBlob(blob, file.filename);
      }, index * 200);
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div className="w-full max-w-5xl h-[85vh] bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl flex flex-col overflow-hidden">
        {/* Modal Header */}
        <div className="bg-slate-950 px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-blue-500/20 border border-blue-500/30 text-blue-400">
              <FileCode2 className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-white">CODSOFT Task 1: Python Project Deliverables</h2>
                <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 font-semibold">
                  Scapy 2.5+
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Production-ready Python scripts, requirements.txt, and complete documentation for your internship submission.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              id="btn-download-all-files"
              onClick={handleDownloadAll}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow transition-colors"
              title="Download all project files at once"
            >
              <FolderDown className="w-3.5 h-3.5" />
              <span>Download All Files</span>
            </button>

            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* File Tabs & Action Bar */}
        <div className="bg-slate-950/60 px-6 py-2.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          {/* Tabs */}
          <div className="flex items-center gap-1.5 overflow-x-auto">
            {Object.keys(PYTHON_PROJECT_FILES).map((fname) => (
              <button
                key={fname}
                onClick={() => setActiveFile(fname)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-all ${
                  activeFile === fname
                    ? 'bg-slate-800 text-cyan-300 font-semibold border border-slate-700 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                }`}
              >
                <FileCode2 className="w-3.5 h-3.5" />
                <span>{fname}</span>
              </button>
            ))}
          </div>

          {/* Code Actions */}
          <div className="flex items-center gap-2">
            <button
              id="btn-copy-code"
              onClick={handleCopy}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied to Clipboard!' : 'Copy Code'}</span>
            </button>

            <button
              id="btn-download-active-file"
              onClick={handleDownloadSingle}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Download {activeFile}</span>
            </button>
          </div>
        </div>

        {/* Code Content Body */}
        <div className="flex-1 overflow-y-auto p-4 bg-slate-950 font-mono text-xs text-slate-200 selection:bg-cyan-500/30">
          <pre className="p-4 rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto leading-relaxed text-[12px]">
            <code>{currentFile?.content}</code>
          </pre>
        </div>

        {/* Footer Quick Instructions */}
        <div className="bg-slate-950 px-6 py-3 border-t border-slate-800 flex flex-wrap items-center justify-between text-xs text-slate-400 gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <span className="font-semibold text-slate-300">Quick Run:</span>
            <code className="bg-slate-900 px-2 py-0.5 rounded text-emerald-300 border border-slate-800">
              pip install -r requirements.txt && sudo python3 netsentry.py
            </code>
          </div>
          <span className="text-slate-500">CODSOFT Cybersecurity Task 1</span>
        </div>
      </div>
    </div>
  );
};
