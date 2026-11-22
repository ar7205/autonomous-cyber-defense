import React, { useState, useRef, useEffect, useCallback } from 'react';
import { createPortal } from 'react-dom';
import { HelpCircle, Info } from 'lucide-react';

/**
 * Standardized, beginner-friendly cybersecurity & machine learning tooltips
 * for the Autonomous Cyber Defense capstone system.
 */
export const TOOLTIP_DEFINITIONS = {
  consensusVoting: {
    title: 'Consensus Voting (2 of 3 Agreement)',
    content:
      'Requires at least 2 of 3 independent Random Forest agents to agree on a threat before mitigation executes. Protects against single-agent false alarms and handles node failures gracefully.',
  },
  attackFamily: {
    title: 'Attack Family Classification',
    content:
      'A dedicated 5-class Random Forest model that categorizes confirmed threats into NSL-KDD attack families: Normal, DoS (Denial of Service), Probe (Surveillance), R2L (Remote to Local), or U2R (User to Root).',
  },
  threatProbability: {
    title: 'Threat Probability Estimate',
    content:
      'Raw ensemble probability output from the Random Forest models. This is an internal model confidence estimate and should not be confused with verified ground-truth probability.',
  },
  nslKdd: {
    title: 'NSL-KDD Benchmark Dataset',
    content:
      'Standard cybersecurity research benchmark dataset. Each record contains 41 sanitized network connection features (protocol, duration, byte counts, flag rates) used to evaluate intrusion detection systems.',
  },
  simulatedAgentFailure: {
    title: 'Simulated Agent Failure',
    content:
      'Tests voting resilience when an agent fails or goes offline. When one agent is offline, the remaining 2 agents must unanimously agree (2-of-2) to isolate threats. With fewer than 2 online agents, the system enters fail-safe mode.',
  },
  virtualMitigation: {
    title: 'Virtual Mitigation (In-Memory)',
    content:
      'Software-only mitigation simulation. Blocked synthetic IP sources are dropped at an in-memory filter within the Python backend. No host OS iptables, firewall rules, or live network adapters are modified.',
  },
  precisionRecall: {
    title: 'Precision vs. Recall',
    content:
      'Precision measures the percentage of flagged threats that were truly malicious (minimizing false alarms). Recall measures the percentage of all actual threats correctly caught by the ensemble (minimizing missed attacks).',
  },
  falsePositiveRate: {
    title: 'False Positive Rate (FPR)',
    content:
      'The fraction of legitimate, normal traffic connections mistakenly classified as malicious. Minimizing FPR ensures normal network operations are not disrupted by defensive actions.',
  },
};

export default function HelpTooltip({
  topic,
  title,
  content,
  placement = 'top',
  className = '',
  iconClassName = '',
  icon: CustomIcon,
}) {
  const [isOpen, setIsOpen] = useState(false);
  const [coords, setCoords] = useState({ top: 0, left: 0, actualPlacement: 'top' });
  const triggerRef = useRef(null);
  const tooltipRef = useRef(null);
  const hideTimeoutRef = useRef(null);

  const def = topic ? TOOLTIP_DEFINITIONS[topic] : null;
  const resolvedTitle = title || def?.title;
  const resolvedContent = content || def?.content;

  const updatePosition = useCallback(() => {
    if (!triggerRef.current) return;
    const triggerRect = triggerRef.current.getBoundingClientRect();
    const tooltipWidth = 288; // w-72 approx 288px
    const tooltipHeight = 110; // estimate before mount
    const margin = 8;

    let targetTop = 0;
    let targetLeft = triggerRect.left + triggerRect.width / 2 - tooltipWidth / 2;
    let actualPlacement = placement;

    if (placement === 'top') {
      if (triggerRect.top - tooltipHeight - margin < 10) {
        // Not enough space above, flip to bottom
        targetTop = triggerRect.bottom + margin;
        actualPlacement = 'bottom';
      } else {
        targetTop = triggerRect.top - tooltipHeight - margin;
      }
    } else {
      if (triggerRect.bottom + tooltipHeight + margin > window.innerHeight - 10) {
        targetTop = triggerRect.top - tooltipHeight - margin;
        actualPlacement = 'top';
      } else {
        targetTop = triggerRect.bottom + margin;
      }
    }

    // Clamp horizontally within screen viewport
    const clampedLeft = Math.max(12, Math.min(window.innerWidth - tooltipWidth - 12, targetLeft));

    setCoords({
      top: Math.round(targetTop),
      left: Math.round(clampedLeft),
      actualPlacement,
    });
  }, [placement]);

  useEffect(() => {
    if (!isOpen) return undefined;
    updatePosition();

    const handleScrollOrResize = () => {
      updatePosition();
    };

    const handleClickOutside = (e) => {
      if (
        triggerRef.current &&
        !triggerRef.current.contains(e.target) &&
        tooltipRef.current &&
        !tooltipRef.current.contains(e.target)
      ) {
        setIsOpen(false);
      }
    };

    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        setIsOpen(false);
      }
    };

    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);

    return () => {
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen, updatePosition]);

  const handleMouseEnter = () => {
    if (hideTimeoutRef.current) clearTimeout(hideTimeoutRef.current);
    setIsOpen(true);
  };

  const handleMouseLeave = () => {
    hideTimeoutRef.current = setTimeout(() => {
      setIsOpen(false);
    }, 150);
  };

  const handleClick = (e) => {
    e.stopPropagation();
    setIsOpen((prev) => !prev);
  };

  const handleFocus = () => {
    setIsOpen(true);
  };

  const handleBlur = (e) => {
    // Only close if focus didn't move inside tooltip
    if (!tooltipRef.current?.contains(e.relatedTarget)) {
      setIsOpen(false);
    }
  };

  const IconComponent = CustomIcon || HelpCircle;

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        onClick={handleClick}
        onMouseEnter={handleMouseEnter}
        onMouseLeave={handleMouseLeave}
        onFocus={handleFocus}
        onBlur={handleBlur}
        aria-label={resolvedTitle ? `Help: ${resolvedTitle}` : 'Help information'}
        aria-expanded={isOpen}
        className={`inline-flex items-center justify-center p-0.5 rounded text-[#94A3B8] hover:text-[#38BDF8] focus:outline-none focus:ring-1 focus:ring-[#38BDF8]/60 transition-colors cursor-pointer align-middle ${className}`}
      >
        <IconComponent className={`w-3.5 h-3.5 ${iconClassName}`} />
      </button>

      {isOpen &&
        createPortal(
          <div
            ref={tooltipRef}
            role="tooltip"
            onMouseEnter={handleMouseEnter}
            onMouseLeave={handleMouseLeave}
            style={{
              top: `${coords.top}px`,
              left: `${coords.left}px`,
            }}
            className="fixed z-[9999] w-72 max-w-[calc(100vw-24px)] p-3.5 rounded-xl bg-[#1B2636] border border-[#4F8CFF]/35 shadow-2xl text-left pointer-events-auto transition-opacity duration-150 backdrop-blur-md"
          >
            {resolvedTitle && (
              <div className="flex items-center gap-1.5 text-xs font-semibold text-[#F1F5F9] mb-1.5 border-b border-white/[0.06] pb-1.5">
                <Info className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
                <span className="truncate">{resolvedTitle}</span>
              </div>
            )}
            <div className="text-[11px] leading-relaxed text-[#94A3B8]">
              {resolvedContent}
            </div>
          </div>,
          document.body
        )}
    </>
  );
}
