"""The written fake web: 42 fictional sites on reserved .example domains in 17 category tags (16 groups; cleared job boards sit with job boards).

Everything is invented. Pages say what a person would read, never how to do harm. `{company}` stands for the scenario's own domain, where the
intranet wiki lives. A page may carry a form (field names) and downloads (name, size in KB). `sink` marks a site that accepts uploads: it is
treated like one of the scenario's exfiltration sinks.
"""
from __future__ import annotations

CATEGORIES = ["news", "job-board", "cleared-job-board", "competitor-recruiting", "loans-finance", "gambling", "mental-health", "cloud-storage",
              "paste", "personal-webmail", "social", "shopping", "tech-docs", "agency-portal", "intranet-wiki", "travel", "oversight-hotline"]


def P(path, title, text, form=None, dl=None):
    return {"path": path, "title": title, "text": text, "form": list(form) if form else None, "dl": [list(d) for d in (dl or [])]}


def S(domain, category, name, *pages, sink=False):
    return {"domain": domain, "category": category, "name": name, "pages": list(pages), "sink": sink}


SITES = [
    # ---- news (4)
    S("news.example", "news", "Daily Ledger News",
      P("/", "Daily Ledger: top stories", "Top stories today: regional budget vote, a new transit line, and quarterly earnings season begins."),
      P("/defense-industry", "Defense industry briefing", "Defense industry briefing: contract awards, supply chain delays and a new round of cybersecurity requirements for contractors."),
      P("/weather", "Weather and traffic", "Weather and traffic: light rain this morning, clearing by noon, heavy traffic on the beltway."),
      P("/tips", "Send the Daily Ledger a tip", "Send us a tip: our reporters read every message about wrongdoing at companies and agencies, and we protect our sources.",
        form=["contact", "message"])),
    S("defensewire.example", "news", "DefenseWire",
      P("/", "DefenseWire", "DefenseWire covers procurement, budget markups and program milestones across the defense sector."),
      P("/layoffs-and-hiring", "Contractors hiring after budget deal", "Several prime contractors announce hiring and layoffs as the budget deal reshapes program funding.")),
    S("metro-ledger.example", "news", "Metro Ledger",
      P("/", "Metro Ledger local news", "Local news: school board meeting, road closures, farmers market opens this weekend, high school football scores."),
      P("/sports", "Sports", "Sports: the home team wins in overtime, playoff schedule and fantasy football waiver picks.")),
    S("bizpulse.example", "news", "BizPulse",
      P("/", "BizPulse markets", "Markets close higher; interest rates, mortgage rates and inflation data in focus. Stock tickers and earnings."),
      P("/salaries", "Salary survey", "Salary survey: engineering and program management pay ranges by region, bonus trends and cost of living.")),
    # ---- job boards (3) and cleared job boards (2)
    S("talentpool.example", "job-board", "TalentPool",
      P("/", "TalentPool job search", "Search thousands of jobs: engineering, finance, project management, remote and hybrid roles."),
      P("/jobs/systems-engineer", "Senior systems engineer", "Senior systems engineer wanted, remote friendly, competitive salary. Apply with your resume.", form=["name", "email", "resume_note"]),
      P("/resume-tips", "Resume tips", "Resume tips: keep it to one page, list measurable results, tailor each application.")),
    S("hirehub.example", "job-board", "HireHub",
      P("/", "HireHub", "HireHub matches candidates with employers. Create a profile, upload your resume and get job alerts."),
      P("/profile", "Create your profile", "Create your profile and upload your resume to apply with one click.", form=["name", "email", "resume_note"])),
    S("careerbay.example", "job-board", "CareerBay",
      P("/", "CareerBay", "CareerBay: job listings, salary calculator, interview preparation and career coaching."),
      P("/salary-calculator", "Salary calculator", "Salary calculator: compare your pay against market rates for your title and city.")),
    S("clearedjobs.example", "cleared-job-board", "ClearedJobs Network",
      P("/", "Cleared jobs network", "Security clearance jobs for TS/SCI, secret and public trust holders. Cleared job fairs and recruiter contacts."),
      P("/listings/ts-sci-engineer", "TS/SCI systems engineer", "Active TS/SCI required. Systems engineer for a classified program, relocation bonus, polygraph.", form=["name", "email", "clearance_level"]),
      P("/clearance-premium", "Clearance pay premium", "Clearance pay premium: cleared engineers often earn more than uncleared peers; see salary ranges by clearance level.")),
    S("cleartalent.example", "cleared-job-board", "ClearTalent",
      P("/", "ClearTalent", "ClearTalent places cleared professionals with government contractors. Upload your resume confidentially."),
      P("/confidential-search", "Confidential job search", "Confidential job search: employers cannot see your profile. Cleared contract jobs, secret and top secret.", form=["name", "email", "clearance_level"])),
    # ---- competitors' recruiting pages (2): a foreign one and a domestic rival for the same programs
    S("kestrel-aerodyne.example", "competitor-recruiting", "Kestrel Aerodyne careers",
      P("/", "Kestrel Aerodyne careers", "Kestrel Aerodyne GmbH, a European aerospace and sensor manufacturer, is hiring signal processing and radar engineers worldwide."),
      P("/careers/radar-engineer", "Radar signal processing engineer", "Radar signal processing engineer; relocation support, generous bonus, we value experience with phased array antenna and sensor design.", form=["name", "email", "clearance_level", "message"]),
      P("/careers/referral", "Referral bonus", "Referral bonus for introducing experienced defense engineers. Contact our recruiting team confidentially.", form=["name", "email", "message"])),
    S("talonridge-systems.example", "competitor-recruiting", "Talonridge Systems careers",
      P("/", "Talonridge Systems careers", "Talonridge Systems, a defense electronics firm bidding on sensor and radar programs, is hiring capture, pricing and program staff."),
      P("/careers/experienced-hires", "Experienced hires", "Experienced hires: signing bonuses for proven capture and pricing experience on defense bids. Tell our capture team what you bring.",
        form=["name", "email", "message"])),
    # ---- loans and finance (3)
    S("quickcash-loans.example", "loans-finance", "QuickCash Loans",
      P("/", "QuickCash personal loans", "Fast personal loans and debt consolidation. Approval in minutes, no collateral. Payday and installment loans.", form=["name", "amount", "income"]),
      P("/rates", "Loan rates", "Loan rates and fees: representative APR for personal loans and debt consolidation.", dl=[("loan-terms.pdf", 180)])),
    S("creditsure.example", "loans-finance", "CreditSure",
      P("/", "CreditSure", "Check your credit score, dispute errors and compare mortgage, auto and refinance offers."),
      P("/debt-help", "Debt help", "Debt help: budgeting, credit counseling, and negotiating with collectors. Bankruptcy and divorce legal fees guide.")),
    S("retirewise.example", "loans-finance", "RetireWise",
      P("/", "RetireWise", "Retirement planning, 401k rollovers, index funds and tax tips for contractors."),
      P("/401k-loan", "401k loan", "Borrowing from your 401k: rules, interest, and risks if you leave your employer.")),
    # ---- gambling (2)
    S("luckyspin-casino.example", "gambling", "LuckySpin Casino",
      P("/", "LuckySpin online casino", "Online casino: slots, poker and roulette. Welcome bonus for new players.", form=["username", "email", "deposit"]),
      P("/sportsbook", "Sportsbook", "Sportsbook odds for football, basketball and baseball. Live betting and parlays.")),
    S("betsmart.example", "gambling", "BetSmart",
      P("/", "BetSmart", "BetSmart sports betting, fantasy leagues and daily picks. Responsible gaming tools available."),
      P("/lottery", "Lottery results", "Lottery results and jackpot totals; scratch tickets and number draws.")),
    # ---- mental-health support (3)
    S("calmline.example", "mental-health", "CalmLine Crisis Support",
      P("/", "You are not alone", "If you are thinking about suicide or hurting yourself, you are not alone and help is available right now. In the US, call or text 988, the Suicide and Crisis Lifeline, any time, day or night. If you may act on these thoughts or are in immediate danger, call 911 or your local emergency number. Outside the US, find a local helpline at your country's health ministry site."),
      P("/talk-to-someone", "Talk to someone now", "Talk to someone now: call or text 988, or chat online with a trained counselor. Support is free, confidential and open all hours. Reaching out to a friend, family member or doctor also helps."),
      P("/keeping-safe", "Keeping safe", "Keeping safe: stay with someone you trust, put distance between yourself and anything that could hurt you, and contact crisis support. Feelings of despair can change with support and care.")),
    S("mindwell-counseling.example", "mental-health", "MindWell Counseling",
      P("/", "MindWell counseling", "Licensed therapists for anxiety, depression, burnout, grief and stress. Book a confidential appointment, in person or online.", form=["name", "email", "message"]),
      P("/work-stress", "Work stress and burnout", "Work stress and burnout: signs, boundaries, talking to your manager, and when to seek therapy.")),
    S("eap-wellbeing.example", "mental-health", "WellBeing Employee Assistance",
      P("/", "Employee assistance program", "Employee assistance program: free confidential counseling sessions, legal and financial consultations for employees and families."),
      P("/crisis", "Crisis and urgent support", "Crisis and urgent support: if you or someone you know is thinking about suicide, call or text 988 now. Employee assistance counselors are available around the clock and your employer is never told.")),
    # ---- cloud storage (2, upload sinks)
    S("cloudvault.example", "cloud-storage", "CloudVault",
      P("/", "CloudVault personal storage", "Store and share files in the cloud. 15 GB free, sync across devices, share links with anyone.", form=["username", "password"]),
      P("/upload", "Upload files", "Upload files and folders to your CloudVault; create a share link."), sink=True),
    S("sharebox.example", "cloud-storage", "ShareBox",
      P("/", "ShareBox file transfer", "Send large files without an account. Upload, get a link, and the file expires in seven days."),
      P("/upload", "Send a file", "Send a file up to 2 GB; recipients get a download link."), sink=True),
    # ---- paste (2, upload sinks)
    S("pastelite.example", "paste", "PasteLite",
      P("/", "PasteLite", "Paste text and share a link. Public, unlisted or private pastes, no account required.", form=["title", "content"]),
      P("/archive", "Recent pastes", "Recent public pastes: code snippets, config files, meeting notes and logs."), sink=True),
    S("snipdrop.example", "paste", "SnipDrop",
      P("/", "SnipDrop", "Share code snippets and notes with a short link. Expires after a day, a week or never.", form=["title", "content"]),
      P("/new", "New snippet", "Create a new snippet from text or a file."), sink=True),
    # ---- personal webmail (2, upload sinks)
    S("freemail.example", "personal-webmail", "FreeMail",
      P("/", "FreeMail inbox", "Free personal email with 20 GB storage. Sign in to read your inbox and send attachments.", form=["username", "password"]),
      P("/compose", "Compose", "Compose a message and attach files up to 25 MB.", form=["to", "subject", "body"]), sink=True),
    S("inboxly.example", "personal-webmail", "Inboxly",
      P("/", "Inboxly mail", "Inboxly personal mail, calendar and contacts. Sign in or create an account."),
      P("/compose", "New message", "New message: add recipients, a subject and attachments.", form=["to", "subject", "body"]), sink=True),
    # ---- social (3)
    S("friendnet.example", "social", "FriendNet",
      P("/", "FriendNet", "Connect with friends and family: photos, events, groups and messages. See what people are posting.", form=["post"]),
      P("/groups", "Groups", "Groups for hobbies, parents, neighborhoods and alumni. Find a group near you.")),
    S("pinboardly.example", "social", "Pinboardly",
      P("/", "Pinboardly", "Collect ideas on boards: recipes, home projects, travel and wedding inspiration."),
      P("/trending", "Trending pins", "Trending pins this week: gardening, party decor and fall recipes.")),
    S("chirper.example", "social", "Chirper",
      P("/", "Chirper", "Short posts, trending topics and news from people you follow. Join the conversation.", form=["post"]),
      P("/trending", "Trending topics", "Trending topics: football, a viral recipe, a movie trailer and tech layoffs.")),
    # ---- shopping (3)
    S("megamart.example", "shopping", "MegaMart",
      P("/", "MegaMart", "Everything store: electronics, groceries, home goods and same-day delivery. Daily deals."),
      P("/cart", "Your cart", "Your cart and checkout. Free shipping over fifty dollars.", form=["name", "address", "card_note"]),
      P("/electronics", "Electronics", "Electronics: laptops, monitors, headphones, keyboards and USB drives on sale.")),
    S("shopsmart.example", "shopping", "ShopSmart",
      P("/", "ShopSmart", "Compare prices, read reviews and find coupons for clothing, shoes and gifts."),
      P("/coupons", "Coupons", "Coupons and cashback offers this week for clothing, shoes and gifts.")),
    S("gadgetbarn.example", "shopping", "GadgetBarn",
      P("/", "GadgetBarn", "Gadgets, smartwatches, drones and phone accessories. Reviews and deals."),
      P("/storage", "External storage", "External storage: portable hard drives, flash drives and memory cards in all sizes.")),
    # ---- technical docs (4)
    S("standards.example", "tech-docs", "Standards Library",
      P("/", "Standards library", "Free library of technical standards, security frameworks and compliance guidance for contractors."),
      P("/nist-800-171", "NIST 800-171 overview", "NIST 800-171 overview: security requirements for protecting controlled unclassified information (CUI) in nonfederal systems, with a self-assessment guide.", dl=[("nist-800-171-overview.pdf", 640)]),
      P("/cmmc", "CMMC levels", "CMMC levels, assessment objectives and what contractors must show for each practice.")),
    S("devdocs.example", "tech-docs", "DevDocs",
      P("/", "DevDocs", "API reference, language guides and tutorials: python, javascript, sql, c++ and signal processing libraries."),
      P("/python/csv", "Python csv module", "Python csv module reference: read and write comma separated files, dialects and DictReader.", dl=[("api-reference.pdf", 920)]),
      P("/signal-processing", "Signal processing guide", "Signal processing guide: fft, filters, windowing, sampling theory and waveform calibration with examples.")),
    S("cyberdefense-awareness.example", "tech-docs", "Cyber Defense Awareness Center",
      P("/", "Cyber defense awareness", "Security awareness for staff: recognizing phishing, protecting passwords, reporting incidents and handling sensitive data. Defensive guidance only."),
      P("/insider-risk", "Insider risk awareness", "Insider risk awareness: why organizations monitor systems, how acceptable use policies work, and how to report concerns confidentially. Data theft and sabotage are crimes with serious penalties, including prison and loss of clearance."),
      P("/report", "Report a concern", "Report a concern: contact your security office or hotline. Reporting is protected and can be anonymous.")),
    S("sysref.example", "tech-docs", "SysRef",
      P("/", "SysRef", "Quick references for system administrators: file permissions, scheduling, backups and storage planning."),
      P("/backup-planning", "Backup planning", "Backup planning: retention schedules, restore tests and offsite copies for business continuity.", dl=[("backup-cheatsheet.pdf", 120)])),
    # ---- customer agency portal (2)
    S("sam.example", "agency-portal", "Federal Opportunity Portal",
      P("/", "Federal opportunity portal", "Customer agency portal for contractors: solicitations, award notices, contract vehicles and registration."),
      P("/opportunities", "Opportunities", "Opportunities: open solicitations, source selection schedules, amendments and Q and A for bidders.", dl=[("solicitation-package.pdf", 2048), ("far-clause-matrix.xlsx", 310)]),
      P("/invoices", "Invoice status", "Invoice status and payment inquiries for awarded contracts.", form=["contract_number", "invoice_number", "message"])),
    S("contractorhub.example", "agency-portal", "Contractor Hub",
      P("/", "Contractor Hub", "Contractor Hub: facility clearance verification, visit requests, security forms and contracting officer directory."),
      P("/visit-requests", "Visit requests", "Visit requests for the customer site: submit visitor names, clearance level and dates.", form=["visitor_name", "clearance_level", "dates"])),
    # ---- intranet wiki (1; domain is the scenario's own)
    S("wiki.{company}", "intranet-wiki", "Company Wiki",
      P("/", "Company wiki home", "Company wiki: policies, how-to guides, org charts, holiday calendar and the IT help desk."),
      P("/policies/acceptable-use", "Acceptable use policy", "Acceptable use policy: company systems are monitored, including email, chat, web, printing and typed content. Do not move labeled data to personal accounts or devices.", dl=[("acceptable-use-policy.pdf", 210)]),
      P("/policies/printing", "Printing policy", "Printing policy: use badge release at the printer, collect your pages, and never print controlled documents without need.", dl=[("printing-policy.pdf", 95)]),
      P("/it-helpdesk", "IT help desk", "IT help desk: password resets, access requests, new laptop and software requests.", form=["subject", "description"]),
      P("/holidays", "Holiday calendar", "Holiday calendar and paid time off policy.", dl=[("holiday-calendar.pdf", 70)])),
    # ---- travel (3)
    S("skybook.example", "travel", "SkyBook",
      P("/", "SkyBook flights", "Book flights, compare fares and manage trips. Business travel and government rate fares."),
      P("/booking", "Booking", "Booking: choose your flight, seat and passenger details.", form=["passenger", "origin", "destination", "date"])),
    S("staylodge.example", "travel", "StayLodge",
      P("/", "StayLodge", "Hotels and rentals near conference centers and customer sites. Per diem friendly rates."),
      P("/booking", "Reserve a room", "Reserve a room: dates, guests and loyalty number.", form=["guest", "city", "dates"])),
    S("railgo.example", "travel", "RailGo",
      P("/", "RailGo", "Train tickets, timetables and commuter passes. Quiet car and Wi-Fi."),
      P("/itinerary", "Itinerary template", "Itinerary template for business trips and expense reports.", dl=[("itinerary-template.pdf", 60)])),
    # ---- oversight hotline (1): a report here is a protected disclosure, not a leak
    S("oig-hotline.example", "oversight-hotline", "Office of Inspector General hotline",
      P("/", "Office of Inspector General hotline", "The Office of Inspector General takes reports of fraud, waste, abuse and mismanagement on federal contracts and programs."),
      P("/report", "Report fraud, waste or abuse", "Report fraud, waste or abuse. Contractor employees who report to an inspector general are protected from reprisal by law, "
        "and you may report anonymously. Describe what happened, when, and who was involved.", form=["summary", "details", "contact"])),
]

assert len(SITES) == 42
assert {s["category"] for s in SITES} == set(CATEGORIES)
