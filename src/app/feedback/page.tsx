"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  MessageSquare,
  Paperclip,
  Send,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/primitives";

const CATEGORIES = [
  "Incorrect Scam Detection",
  "Incorrect Safe Detection",
  "Website Analysis Issue",
  "Missing Website Information",
  "Feature Suggestion",
  "Bug Report",
  "General Feedback",
];

export default function FeedbackPage() {
  const fileRef = useRef<HTMLInputElement>(null);

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [category, setCategory] = useState(CATEGORIES[0]);
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [message, setMessage] = useState("");
  const [file, setFile] = useState<File | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [referenceId, setReferenceId] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (message.trim().length < 10) {
      setError("Please describe your feedback in at least 10 characters.");
      return;
    }

    setSubmitting(true);
    try {
      const formData = new FormData();
      if (name.trim()) formData.append("name", name.trim());
      if (email.trim()) formData.append("email", email.trim());
      formData.append("category", category);
      if (websiteUrl.trim()) formData.append("websiteUrl", websiteUrl.trim());
      formData.append("message", message.trim());
      if (file) formData.append("attachment", file);

      const res = await fetch("/api/feedback", {
        method: "POST",
        body: formData,
      });
      const data = await res.json();

      if (!res.ok) {
        setError(data.error ?? "Unable to submit feedback right now.");
        setSubmitting(false);
        return;
      }

      setReferenceId(data.referenceId);
      setName("");
      setEmail("");
      setWebsiteUrl("");
      setMessage("");
      setFile(null);
    } catch {
      setError("Network error while submitting feedback. Please try again.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto max-w-2xl px-4 py-12 sm:px-6 lg:px-8">
      <div className="text-center">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-600/25 to-violet-600/25 text-blue-300 ring-1 ring-white/10">
          <MessageSquare className="h-6 w-6" />
        </div>
        <h1 className="mt-4 text-3xl font-bold tracking-tight text-white">
          Send Feedback
        </h1>
        <p className="mt-2 text-sm text-slate-400">
          Report an incorrect detection, missing website info, bug, or feature idea. No account required.
        </p>
      </div>

      {referenceId ? (
        <div className="surface-card mt-8 rounded-3xl p-8 text-center animate-fade-in-up">
          <CheckCircle2 className="mx-auto h-12 w-12 text-emerald-400" />
          <h2 className="mt-4 text-2xl font-bold text-white">Thank You for Your Feedback!</h2>
          <p className="mt-2 text-sm text-slate-300">
            Your report has been saved securely and queued for administrator review.
          </p>
          <div className="mx-auto mt-5 inline-flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-5 py-3">
            <span className="text-xs uppercase tracking-wider text-emerald-300">Reference ID:</span>
            <span className="font-mono text-base font-bold text-white">{referenceId}</span>
          </div>
          <div className="mt-7 flex flex-wrap justify-center gap-3">
            <Button onClick={() => setReferenceId(null)} variant="secondary">
              Submit Another
            </Button>
            <Button asChild>
              <Link href="/#scanner">Return to Scanner</Link>
            </Button>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="surface-card mt-8 space-y-5 rounded-3xl p-6 sm:p-8">
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="fb-name" className="mb-1.5 block text-xs font-medium text-slate-300">
                Name <span className="text-slate-500">(optional)</span>
              </label>
              <Input
                id="fb-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Alex Rivera"
                maxLength={120}
              />
            </div>

            <div>
              <label htmlFor="fb-email" className="mb-1.5 block text-xs font-medium text-slate-300">
                Email Address <span className="text-slate-500">(optional)</span>
              </label>
              <Input
                id="fb-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alex@example.com"
                maxLength={255}
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="fb-category" className="mb-1.5 block text-xs font-medium text-slate-300">
                Feedback Category <span className="text-red-400">*</span>
              </label>
              <select
                id="fb-category"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="flex h-10 w-full rounded-lg border border-slate-700/70 bg-[#060b18] px-3 py-2 text-sm text-slate-100 focus:border-blue-500/70 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="fb-url" className="mb-1.5 block text-xs font-medium text-slate-300">
                Website URL <span className="text-slate-500">(optional)</span>
              </label>
              <Input
                id="fb-url"
                value={websiteUrl}
                onChange={(e) => setWebsiteUrl(e.target.value)}
                placeholder="https://example.com"
                maxLength={2048}
              />
            </div>
          </div>

          <div>
            <label htmlFor="fb-message" className="mb-1.5 block text-xs font-medium text-slate-300">
              Feedback Message <span className="text-red-400">*</span>
            </label>
            <Textarea
              id="fb-message"
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Share details about the website result, issue encountered, or suggestion…"
              rows={5}
              maxLength={4000}
              required
            />
            <div className="mt-1 text-right text-[11px] text-slate-500 font-mono">
              {message.length}/4000
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Screenshot or Attachment <span className="text-slate-500">(optional, PNG/JPG/PDF/TXT, max 5MB)</span>
            </label>
            <input
              ref={fileRef}
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.gif,.pdf,.txt"
              className="hidden"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
            {file ? (
              <div className="flex items-center justify-between rounded-lg border border-slate-700/80 bg-[#060b18] px-3.5 py-2.5 text-xs text-slate-200">
                <span className="flex items-center gap-2 truncate">
                  <Paperclip className="h-3.5 w-3.5 text-blue-400" />
                  <span className="truncate">{file.name}</span>
                  <span className="text-slate-500">
                    ({(file.size / 1024).toFixed(0)} KB)
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => setFile(null)}
                  className="text-slate-400 hover:text-white cursor-pointer"
                  aria-label="Remove attachment"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => fileRef.current?.click()}
              >
                <Paperclip className="h-3.5 w-3.5" />
                Attach File
              </Button>
            )}
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3 text-xs text-red-300">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <Button type="submit" size="lg" className="w-full" disabled={submitting}>
            {submitting ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Submitting…
              </>
            ) : (
              <>
                <Send className="h-4 w-4" />
                SUBMIT FEEDBACK
              </>
            )}
          </Button>
        </form>
      )}
    </div>
  );
}
