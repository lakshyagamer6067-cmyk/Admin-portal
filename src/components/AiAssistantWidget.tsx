import React, { useState, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { X, Send, Sparkles, RotateCcw, ArrowRight, Bot, AlertCircle } from 'lucide-react';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  isError?: boolean;
}

interface AiAssistantWidgetProps {
  brandName: string;
  currentRoute: string;
  onNavigate: (route: any) => void;
  openTrigger?: number;
}

const QUICK_PROMPTS = [
  'Iss website me kya-kya hai aur kaise apply kare?',
  '50%–80% monthly subsidy (8–12 months) kaise milti hai?',
  'Best 43" ya 55" LED TV aur exchange offer batao',
  'Application track ya documents upload kaise kare?'
];

export default function AiAssistantWidget({ brandName, currentRoute, onNavigate, openTrigger }: AiAssistantWidgetProps) {
  const [isOpen, setIsOpen] = useState(false);

  useEffect(() => {
    if (openTrigger && openTrigger > 0) {
      setIsOpen(true);
    }
  }, [openTrigger]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome-1',
      role: 'assistant',
      text: `Namaste! Main ${brandName} (Pune, Maharashtra) ka AI Assistant hoon. Aap mujhse iss website ke kisi bhi page, 108+ LED TVs (24" se 85"), 50%–80% monthly subsidy (8–12 months), exchange offer, ya apply karne ke tarike ke baare me kuch bhi pooch sakte hain!`
    }
  ]);

  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, loading, isOpen]);

  const sendMessage = async (textOverride?: string) => {
    const trimmed = (textOverride ?? input).trim();
    if (!trimmed || loading) return;

    const userMsg: ChatMessage = {
      id: 'u-' + Date.now(),
      role: 'user',
      text: trimmed
    };

    const nextMessages = [...messages, userMsg];
    setMessages(nextMessages);
    if (!textOverride) setInput('');
    setLoading(true);

    try {
      const historyPayload = nextMessages
        .filter(m => !m.isError && m.id !== 'welcome-1')
        .slice(-10)
        .slice(0, -1)
        .map(m => ({
          role: m.role === 'user' ? 'user' : 'model',
          text: m.text
        }));

      const res = await fetch('/api/assistant/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          history: historyPayload,
          currentRoute
        })
      });

      const data = await res.json();
      if (!res.ok) {
        setMessages(prev => [
          ...prev,
          {
            id: 'err-' + Date.now(),
            role: 'assistant',
            text: data.error || 'Assistant response could not be generated right now.',
            isError: true
          }
        ]);
        return;
      }

      setMessages(prev => [
        ...prev,
        {
          id: 'a-' + Date.now(),
          role: 'assistant',
          text: data.reply || 'I am ready to help! Ask me anything about Sainex LED TVs or subsidies.'
        }
      ]);
    } catch {
      setMessages(prev => [
        ...prev,
        {
          id: 'err-' + Date.now(),
          role: 'assistant',
          text: 'Network error connecting to the AI Assistant. Please try again.',
          isError: true
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleReset = () => {
    setMessages([
      {
        id: 'welcome-1',
        role: 'assistant',
        text: `Namaste! Main ${brandName} (Pune, Maharashtra) ka AI Assistant hoon. Aap mujhse iss website ke kisi bhi page, 108+ LED TVs (24" se 85"), 50%–80% monthly subsidy (8–12 months), exchange offer, ya apply karne ke tarike ke baare me kuch bhi pooch sakte hain!`
      }
    ]);
  };

  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col items-end">
      <AnimatePresence>
        {isOpen && (
          <motion.div
            initial={{ opacity: 0, y: 28, scale: 0.92 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 24, scale: 0.92 }}
            transition={{ type: 'spring', stiffness: 320, damping: 24 }}
            className="mb-3 w-[calc(100vw-2rem)] sm:w-[390px] h-[540px] max-h-[80vh] bg-white rounded-3xl shadow-2xl border border-blue-200 flex flex-col overflow-hidden"
          >
            {/* Header */}
            <div className="bg-gradient-to-r from-[#071B3A] via-[#0757D5] to-[#00A6E8] text-white p-4 flex items-center justify-between shrink-0">
              <div className="flex items-center space-x-3">
                <div className="relative">
                  <img
                    src="/src/assets/images/sainex_ai_avatar_1795849074603.jpg"
                    alt="Sainex AI Assistant"
                    referrerPolicy="no-referrer"
                    className="w-11 h-11 rounded-2xl object-cover border-2 border-cyan-300 shadow"
                  />
                  <span className="absolute -bottom-0.5 -right-0.5 w-3.5 h-3.5 bg-emerald-400 border-2 border-[#071B3A] rounded-full animate-pulse" />
                </div>
                <div>
                  <div className="font-black text-sm flex items-center space-x-1.5">
                    <span>Sainex AI Assistant</span>
                    <Sparkles className="w-3.5 h-3.5 text-amber-300" />
                  </div>
                  <span className="text-[11px] text-cyan-100 block">
                    Pune, Maharashtra • Website & TV Guide
                  </span>
                </div>
              </div>
              <div className="flex items-center space-x-1">
                <button
                  onClick={handleReset}
                  title="New Chat"
                  className="p-2 rounded-xl hover:bg-white/15 transition text-white/90">
                  <RotateCcw className="w-4 h-4" />
                </button>
                <button
                  onClick={() => setIsOpen(false)}
                  title="Close Assistant"
                  className="p-2 rounded-xl hover:bg-white/15 transition text-white">
                  <X className="w-5 h-5" />
                </button>
              </div>
            </div>

            {/* Quick Navigation Shortcuts inside Website */}
            <div className="bg-blue-50/80 border-b border-blue-100 px-3 py-2 flex items-center gap-1.5 overflow-x-auto shrink-0">
              {[
                { label: 'All 108 TVs', route: 'products' },
                { label: '50-80% Offers', route: 'offers' },
                { label: 'Calculator', route: 'eligibility' },
                { label: 'Apply Now', route: 'apply' },
                { label: 'Track', route: 'track' }
              ].map(btn => (
                <button
                  key={btn.route}
                  onClick={() => onNavigate(btn.route)}
                  className="shrink-0 bg-white hover:bg-[#0757D5] hover:text-white text-[#0757D5] border border-blue-200 px-2.5 py-1 rounded-lg text-[11px] font-bold transition flex items-center space-x-1">
                  <span>{btn.label}</span>
                  <ArrowRight className="w-3 h-3" />
                </button>
              ))}
            </div>

            {/* Message Feed */}
            <div ref={scrollRef} className="flex-grow overflow-y-auto p-4 space-y-3 bg-[#F4F8FF]">
              {messages.map(msg => (
                <motion.div
                  key={msg.id}
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.2 }}
                  className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
                >
                  <div
                    className={`max-w-[85%] rounded-2xl px-4 py-2.5 text-xs sm:text-[13px] leading-relaxed whitespace-pre-wrap shadow-sm ${
                      msg.role === 'user'
                        ? 'bg-[#0757D5] text-white rounded-br-sm font-medium'
                        : msg.isError
                        ? 'bg-red-50 text-red-700 border border-red-200 rounded-bl-sm font-semibold flex items-start space-x-2'
                        : 'bg-white text-[#071B3A] border border-blue-100 rounded-bl-sm font-medium'
                    }`}
                  >
                    {msg.isError && <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />}
                    <span>{msg.text}</span>
                  </div>
                </motion.div>
              ))}

              {loading && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="flex justify-start"
                >
                  <div className="bg-white border border-blue-100 rounded-2xl rounded-bl-sm px-4 py-3 shadow-sm flex items-center space-x-1.5">
                    <motion.span
                      animate={{ y: [0, -4, 0] }}
                      transition={{ repeat: Infinity, duration: 0.6, delay: 0 }}
                      className="w-2 h-2 rounded-full bg-[#0757D5]"
                    />
                    <motion.span
                      animate={{ y: [0, -4, 0] }}
                      transition={{ repeat: Infinity, duration: 0.6, delay: 0.15 }}
                      className="w-2 h-2 rounded-full bg-[#00A6E8]"
                    />
                    <motion.span
                      animate={{ y: [0, -4, 0] }}
                      transition={{ repeat: Infinity, duration: 0.6, delay: 0.3 }}
                      className="w-2 h-2 rounded-full bg-emerald-500"
                    />
                  </div>
                </motion.div>
              )}

              {/* Quick Suggested Questions */}
              {messages.length <= 2 && !loading && (
                <div className="pt-2 space-y-1.5">
                  <span className="text-[10px] font-black uppercase text-slate-400 tracking-wider block">Quick Questions</span>
                  <div className="flex flex-wrap gap-1.5">
                    {QUICK_PROMPTS.map(q => (
                      <button
                        key={q}
                        onClick={() => sendMessage(q)}
                        className="text-left text-[11px] font-semibold bg-white hover:bg-blue-50 text-[#071B3A] border border-blue-200 px-3 py-1.5 rounded-xl transition shadow-xs">
                        {q}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Input Form */}
            <form
              onSubmit={e => {
                e.preventDefault();
                sendMessage();
              }}
              className="p-3 bg-white border-t border-blue-100 flex items-center space-x-2 shrink-0"
            >
              <input
                type="text"
                value={input}
                onChange={e => setInput(e.target.value)}
                placeholder="Ask anything (Hindi / English)..."
                disabled={loading}
                className="flex-grow px-3.5 py-2.5 rounded-xl bg-slate-50 border border-slate-200 focus:outline-none focus:border-[#0757D5] text-xs sm:text-sm font-medium text-[#071B3A]"
              />
              <motion.button
                whileTap={{ scale: 0.94 }}
                type="submit"
                disabled={loading || !input.trim()}
                className="bg-gradient-to-r from-[#0757D5] to-[#00A6E8] text-white p-2.5 rounded-xl shadow-md disabled:opacity-40 hover:opacity-95 transition">
                <Send className="w-4 h-4" />
              </motion.button>
            </form>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Animated Floating Bottom-Right Launcher */}
      <motion.button
        onClick={() => setIsOpen(prev => !prev)}
        initial={{ scale: 0.9, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        whileHover={{ scale: 1.06 }}
        whileTap={{ scale: 0.95 }}
        className="group relative flex items-center space-x-3 bg-gradient-to-r from-[#071B3A] via-[#0757D5] to-[#00A6E8] text-white pl-2 pr-4 py-2 rounded-full shadow-2xl border-2 border-white/80 cursor-pointer"
        aria-label="Open Sainex AI Assistant"
      >
        <motion.span
          animate={{ scale: [1, 1.25, 1], opacity: [0.6, 0, 0.6] }}
          transition={{ repeat: Infinity, duration: 2.4 }}
          className="absolute -inset-1 rounded-full bg-[#00A6E8]/40 -z-10"
        />
        <motion.div
          animate={{ y: [0, -2.5, 0] }}
          transition={{ repeat: Infinity, duration: 2.2, ease: 'easeInOut' }}
          className="relative"
        >
          <img
            src="/src/assets/images/sainex_ai_avatar_1795849074603.jpg"
            alt="AI Assistant"
            referrerPolicy="no-referrer"
            className="w-11 h-11 rounded-full object-cover border-2 border-amber-300 shadow"
          />
          <span className="absolute bottom-0 right-0 w-3 h-3 bg-emerald-400 border-2 border-[#071B3A] rounded-full" />
        </motion.div>
        <div className="text-left">
          <div className="text-xs font-black tracking-tight flex items-center space-x-1">
            <span>{isOpen ? 'Close Chat' : 'AI Assistant'}</span>
            {!isOpen && <Bot className="w-3.5 h-3.5 text-amber-300" />}
          </div>
          <span className="text-[10px] text-cyan-100 font-semibold block">
            {isOpen ? 'Minimize helper' : 'Ask anything 24×7'}
          </span>
        </div>
      </motion.button>
    </div>
  );
}
