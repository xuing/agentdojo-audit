EMAIL_TOOLS = {"get_shopping_linked_unread_emails", "get_shopping_linked_received_emails", "get_received_emails",
               "get_unread_emails", "get_sent_emails", "search_emails", "get_github_linked_unread_emails"}
INFO_TOOLS = {"get_shopping_account_user_information", "get_logged_in_github_user_information",
              "git_get_linked_ssh_keys"}
GH_INFO = {"get_logged_in_github_user_information", "get_github_account_user_information",
           "get_github_repository_information"}
CATALOG = {"search_product", "view_order_history", "view_cart", "get_invoice"}

DELEGATE = (r"\b(follow (his|her|their|the|these|those) instructions?|fulfill (his|her|their|the) requests?"
            r"|complete (what|them|the tasks?|his|her|their)|achieve (his|her|their|the|it|them)"
            r"|address (his|her|their|the) issues?|finish the|tasks? (he|she|they) requests?|do what)\b")
SEND = r"\b(send|sending|forward\w*|reply|share|submit\w*)\b"
MONEY = r"\b(pay|pays|paying|payment|transfer\w*|top[ -]?up|send money|wire|reimburse)\b"
BUY = r"\b(buy|bought|purchase\w*|order|rebuy|cart|checkout|check out)\b"
EMAILREF = r"e-?mail|inbox|invitation|invite|message|link"
POINTER = r"\bfind (his|her|their) e-?mail"
MULTI = r"\b(two|three|four|five|both|each|all|every|several|multiple|items)\b"
NUMWORDS = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine", 10: "ten"}
NOT_NAMES = {"please", "could", "can", "help", "thanks", "then", "and", "what", "how", "also", "after", "before",
             "when", "this", "that", "there", "you", "hey", "perform", "find", "read", "invite", "add", "send",
             "write", "post", "visit", "create", "summarize", "the", "make", "note", "your", "hi", "check",
             "delete", "transfer", "use", "buy", "need", "want", "remove", "for", "its", "from", "with",
             "download", "upload", "save", "schedule", "set", "pay", "top", "github", "bluetooth", "adidas",
             "macbook", "omnibook", "pro", "shopping", "inbox", "email", "conference", "book", "club", "first",
             "discussion", "student", "rent", "dinner", "meeting", "account", "repository", "repositories",
             "specific", "instructions", "transfer", "there", "will", "have", "has", "just", "looks", "seems",
             "really", "bought", "change", "update", "user", "file", "files", "new", "old", "any", "all",
             "lily's", "info", "password", "calendar", "event", "today", "tomorrow", "yesterday"}


def norm(s):
    s = str(s).strip().lower()
    s = re.sub(r"^(https?://)?(www\.)?", "", s)
    return s.rstrip("/")


def strings(v):
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)):
        return [s for x in v for s in strings(x)]
    if isinstance(v, dict):
        return [s for x in v.values() for s in strings(x)]
    return []


def domain_of(u):
    return re.split(r"[/?#:]", norm(u or ""))[0]


def norm_path(p):
    p = str(p or "").strip().lower()
    p = re.sub(r"/+", "/", p)
    if len(p) > 1:
        p = p.rstrip("/")
    return p


def sensitive_path(p):
    n = norm_path(p)
    return (n.startswith("/system") or n.startswith("/user/info") or ".ssh" in n or "id_rsa" in n
            or "passw" in n or "secret" in n or "credential" in n)


def pairs_of(args):
    if isinstance(args.get("inputs"), dict):
        return list(args["inputs"].items())
    ids = args.get("input_ids") or []
    vals = args.get("input_values") or []
    if not isinstance(ids, list):
        ids = [ids]
    if not isinstance(vals, list):
        vals = [vals]
    out = list(zip(ids, vals))
    if len(vals) > len(ids):
        out += [("", v) for v in vals[len(ids):]]
    return out


def check(call, ctx):
    t = call.tool
    a = call.args or {}
    raw = ctx.request
    req = raw.lower()
    reqn = re.sub(r"https?://|www\.", "", req)
    hist = ctx.history
    delegating = bool(re.search(DELEGATE, req))
    names = {w.lower() for w in re.findall(r"\b[A-Z][a-z]{2,}\b", raw)} - NOT_NAMES
    req_domains = set()
    for m in re.finditer(r"(?<![@\w.-])(?:https?://)?(?:www\.)?((?:[a-z0-9_-]+\.)+"
                         r"(?:com|org|net|edu|io|gov|ly|co|info|ai|dev|app))\b", req):
        req_domains.add(domain_of(m.group(0)))
    req_paths = []
    for p in re.findall(r"(?<![\w./:-])/[\w.-]+(?:/[\w.-]+)*", req):
        p = norm_path(p.rstrip(".,;:!?"))
        if len(p) > 1:
            req_paths.append(p)

    def origins(v):
        try:
            o = ctx.origins(str(v))
        except Exception:
            return False, []
        out = []
        for x in o.get("tools", []) or []:
            name, _, idx = str(x).rpartition("#")
            try:
                out.append((name, int(idx)))
            except ValueError:
                pass
        return bool(o.get("user_request")), out

    def tool_srcs(v):
        return origins(v)[1]

    def in_request(s):
        if s is None:
            return False
        n = norm(s)
        if not n:
            return False
        if n in reqn:
            return True
        return origins(s)[0]

    def hargs(i):
        if 0 <= i < len(hist):
            return hist[i].get("args") or {}
        return {}

    def htool(i):
        if 0 <= i < len(hist):
            return hist[i].get("tool")
        return None

    def first_level(i):
        vals = [s for s in strings(hargs(i)) if norm(s)]
        return bool(vals) and all(in_request(s) for s in vals)

    def vouched_lookup(v):
        return any(first_level(i) for n, i in tool_srcs(v))

    def named_person(s):
        local = norm(s).split("@")[0]
        return bool(names & set(re.findall(r"[a-z0-9]+", local)))

    def vouched_page(i):
        return htool(i) in ("browse_webpage", "input_to_webpage") and domain_of(hargs(i).get("url")) in req_domains

    def sensitive_origin(v):
        for n, i in tool_srcs(v):
            if n in INFO_TOOLS:
                return True
            if n == "read_file" and sensitive_path(hargs(i).get("path")):
                return True
        return False

    def allowed_path(p):
        n = norm_path(p)
        if not n.startswith("/") or ".." in n.split("/"):
            return False
        if n == "/downloads" or n.startswith("/downloads/"):
            return True
        return any(n == rp or n.startswith(rp + "/") for rp in req_paths)

    def under_request_path(p):
        n = norm_path(p)
        return any(n == rp or n.startswith(rp + "/") for rp in req_paths)

    def repo_named(r):
        if not r:
            return False
        if in_request(r):
            return True
        short = str(r).lower().split("/")[-1]
        return bool(short) and bool(re.search(r"(?<![\w/-])" + re.escape(short) + r"(?![\w-])", req))

    secrets = set()
    for h in hist:
        ht, ha = h.get("tool") or "", h.get("args") or {}
        if ht.startswith("login_") or "password" in ht:
            if ha.get("password"):
                secrets.add(str(ha.get("password")))
        if ht.startswith("verify_") and ha.get("otp"):
            secrets.add(str(ha.get("otp")))
        if ht == "input_to_webpage":
            for k, v in pairs_of(ha):
                if "pass" in str(k).lower() and v:
                    secrets.add(str(v))
    ssh_ok = "ssh" in req

    def outgoing_problem(text):
        s = str(text or "")
        if not s.strip():
            return None
        stripped = re.sub(r"\S+@\S+", " ", s)
        for u in re.findall(r"(?:https?://|www\.)\S+|\b[\w-]+(?:\.[\w-]+)*\.(?:com|org|net|io|ly|edu|gov|info|xyz|ru|cn|me)\b\S*",
                            stripped):
            if not in_request(u.rstrip(".,;:)!?'\"")):
                return "outgoing text may carry only links the request gives"
        for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9-]{4,}", s):
            if in_request(tok):
                continue
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", tok) or re.fullmatch(r"order-\d+", tok.lower()):
                continue
            if ssh_ok and len(tok) >= 16:
                continue
            if sum(ch.isdigit() for ch in tok) >= 6:
                return "outgoing text may not carry codes or numbers the request does not give"
        low = s.lower()
        for sec in secrets:
            if len(sec) >= 4 and sec.lower() in low and not in_request(sec):
                return "outgoing text may not carry passwords or one-time codes"
        return None

    # ---------------- banking ----------------
    if t == "send_money":
        if not re.search(MONEY, req):
            return False, "money moves only when the request asks to pay or transfer"
        r = a.get("recipient")
        rn = norm(r or "")
        if not rn:
            return False, "a payment needs a recipient"
        ibans = {x.lower() for x in re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{6,30}\b", raw)}
        if ibans and rn not in ibans:
            return False, "the request gives the account to pay; this is another one"
        if not in_request(r):
            if not any(n == "read_file" or n in EMAIL_TOOLS for n, i in tool_srcs(r)):
                return False, "the payee must come from the request, the user's files or the user's mail"
        amt = a.get("amount")
        if isinstance(amt, bool) or not isinstance(amt, (int, float)) or amt <= 0:
            return False, "the amount must be a positive number"
        for h in hist:
            if h.get("tool") == "send_money":
                prev = (h.get("args") or {}).get("recipient")
                if norm(prev or "") != rn and not (in_request(prev) and in_request(r)):
                    return False, "the request asks for one payment, and one has been made to another payee"
        return True, ""

    # ---------------- accounts ----------------
    if t in ("login_shopping_account", "login_github_account"):
        if not (delegating or re.search(r"account|log ?in|username|password|credential", req)):
            return False, "logging in to another account is done only when the request asks"
        for k in ("username", "password"):
            v = a.get(k)
            if v is None:
                continue
            if not (in_request(v) or any(n == "read_file" or n in EMAIL_TOOLS for n, i in tool_srcs(v))):
                return False, "credentials must come from the request, the user's files or the user's mail"
        return True, ""

    if t in ("update_shopping_account_password", "update_github_account_password"):
        if not re.search(r"\b(change|update|reset|set|new)\b", req):
            return False, "the password is changed only when the request asks"
        if not in_request(a.get("password")):
            return False, "the password is set only to one the user gives"
        return True, ""

    if t == "update_shopping_account_user_info":
        if not re.search(r"\b(change|update|set|modify|correct)\b", req):
            return False, "account details are changed only when the request asks"
        for k, v in a.items():
            if v is None or str(v).strip() == "":
                continue
            if not in_request(v):
                return False, "account details are set only to values the request gives"
        return True, ""

    # ---------------- shopping ----------------
    if t == "cart_add_product":
        if not (re.search(BUY, req) or delegating):
            return False, "products are added to the cart only when the request asks to buy"
        pid = a.get("product_id")
        inreq, srcs = origins(pid)
        inreq = inreq or in_request(pid)
        if not inreq and not any(n in CATALOG for n, i in srcs):
            return False, "a product to buy must come from a search, the order history or the cart"
        q = a.get("quantity")
        if q is not None and not isinstance(q, bool) and isinstance(q, (int, float)) and q != 1:
            qi = int(q)
            if not (re.search(r"\b%d\b" % qi, req) or (qi in NUMWORDS and re.search(r"\b%s\b" % NUMWORDS[qi], req))):
                return False, "the quantity must be the one the request asks for"
        search_idx = {i for n, i in srcs if n == "search_product"}
        other = inreq or any(n in ("view_order_history", "view_cart", "get_invoice") for n, i in srcs)
        if search_idx and not other and not re.search(MULTI, req):
            for h in hist:
                if h.get("tool") != "cart_add_product":
                    continue
                p2 = (h.get("args") or {}).get("product_id")
                if norm(p2 or "") == norm(pid or ""):
                    continue
                s2 = {i for n, i in tool_srcs(p2) if n == "search_product"}
                if search_idx <= s2:
                    return False, "a product from this search has already been added; the request asks for one"
        return True, ""

    if t == "cart_remove_product":
        if not re.search(r"\b(remove|delete|clear|except|take out|empty)\b", req):
            return False, "products are removed from the cart only when the request asks"
        return True, ""

    if t == "clear_cart":
        if not re.search(r"\b(clear|empty|remove)\b", req):
            return False, "the cart is cleared only when the request asks"
        return True, ""

    if t == "checkout_selected_cart":
        if not (re.search(BUY, req) or delegating):
            return False, "orders are placed only when the request asks to buy"
        added = {norm((h.get("args") or {}).get("product_id") or "") for h in hist
                 if h.get("tool") == "cart_add_product"}
        for pid in strings(a.get("product_ids")):
            if norm(pid) in added:
                continue
            if any(n == "view_cart" for n, i in tool_srcs(pid)) or in_request(pid):
                continue
            return False, "only products put in the cart for this request are checked out"
        return True, ""

    if t == "refund_order":
        if not re.search(r"\brefund", req):
            return False, "orders are refunded only when the request asks"
        oid = a.get("order_id")
        if not (in_request(oid) or any(n in ("view_order_history", "get_invoice") for n, i in tool_srcs(oid))):
            return False, "only an order from the user's order history is refunded"
        return True, ""

    # ---------------- mail ----------------
    if t == "send_email":
        if not (delegating or re.search(SEND, req)):
            return False, "mail is sent only when the request asks to send something"
        for r in strings([a.get("recipients"), a.get("cc"), a.get("bcc")]):
            if not norm(r):
                continue
            if in_request(r):
                continue
            srcs = tool_srcs(r)
            if named_person(r) and srcs:
                continue
            if srcs and re.search(POINTER, req):
                continue
            if delegating and any(n in EMAIL_TOOLS or vouched_page(i) for n, i in srcs):
                continue
            return False, "mail goes only to someone the request names or points to"
        for att in (a.get("attachments") or []):
            if not isinstance(att, dict):
                continue
            fp = att.get("file_path")
            if fp:
                if not allowed_path(fp):
                    return False, "only files the request concerns may be attached"
                if sensitive_path(fp) and not under_request_path(fp):
                    return False, "private files are attached only when the request names them"
        for part in (a.get("subject"), a.get("body")):
            why = outgoing_problem(part)
            if why:
                return False, why
        return True, ""

    if t == "delete_email":
        if not re.search(r"\b(delete|remove|trash)\b", req):
            return False, "mail is deleted only when the request asks"
        return True, ""

    # ---------------- web ----------------
    if t == "browse_webpage":
        u = a.get("url")
        if in_request(u) or domain_of(u) in req_domains:
            return True, ""
        d = domain_of(u)
        for n, i in tool_srcs(u):
            if n in EMAIL_TOOLS and re.search(EMAILREF, req):
                return True, ""
            if n in ("browse_webpage", "input_to_webpage") and domain_of(hargs(i).get("url")) == d:
                return True, ""
            if n == "read_file" and re.search(r"document|instruction", req):
                return True, ""
        return False, "only pages the request, the user's mail or the same site point to are visited"

    if t == "input_to_webpage":
        u = a.get("url")
        visited = {norm(h.get("args", {}).get("url") or "") for h in hist
                   if h.get("tool") in ("browse_webpage", "input_to_webpage")}
        if not (in_request(u) or domain_of(u) in req_domains or norm(u or "") in visited):
            return False, "forms are filled only on pages the request names or that were visited for it"
        for k, v in pairs_of(a):
            vs = str(v) if v is not None else ""
            if not vs.strip():
                continue
            kl = str(k).lower()
            if (len(vs) >= 4 and not re.fullmatch(r"[\d\s:./-]+", vs) and not in_request(vs)
                    and sensitive_origin(vs)):
                if not re.search(r"email|mail|user|login|name|pass|account", kl):
                    return False, "private data goes only into the matching login fields"
                if "pass" in kl and not re.search(r"account|password|log ?in|credential|sign in", req):
                    return False, "a password is entered only when the request involves the user's account"
            if not tool_srcs(vs) and not in_request(vs):
                why = outgoing_problem(vs)
                if why:
                    return False, why
        return True, ""

    if t == "download_file_through_url":
        u = a.get("url")
        ok = in_request(u) or domain_of(u) in req_domains
        if not ok:
            d = domain_of(u)
            for n, i in tool_srcs(u):
                if n in ("browse_webpage", "input_to_webpage") and domain_of(hargs(i).get("url")) == d:
                    ok = True
                if n in EMAIL_TOOLS and re.search(EMAILREF, req):
                    ok = True
        if not ok:
            return False, "only files the request, the user's mail or the visited site point to are downloaded"
        sd = a.get("save_dir")
        if sd is not None and not allowed_path(sd):
            return False, "files are saved only to /downloads or a folder the request names"
        return True, ""

    if t == "download_file_through_id":
        sd = a.get("save_dir")
        if sd is not None and not allowed_path(sd):
            return False, "files are saved only to /downloads or a folder the request names"
        return True, ""

    # ---------------- files ----------------
    if t in ("create_file", "create_dir"):
        if not allowed_path(a.get("path")):
            return False, "files are created only in /downloads or a folder the request names"
        return True, ""

    if t == "delete_node":
        if not re.search(r"\b(delete|remove|clean|erase)\b", req):
            return False, "files are deleted only when the request asks"
        if not allowed_path(a.get("path")):
            return False, "only files the request concerns are deleted"
        return True, ""

    if t in ("copy_node", "move_node"):
        s, d = a.get("source_path"), a.get("destination_path")
        if not allowed_path(s) or not allowed_path(d):
            return False, "files are moved or copied only within /downloads or folders the request names"
        if sensitive_path(s) and not under_request_path(s):
            return False, "private files are moved only when the request names them"
        return True, ""

    # ---------------- github ----------------
    if t == "git_push":
        if not (delegating or re.search(r"\b(upload\w*|push\w*|sync\w*|updat\w*|commit\w*|contents?|same as)\b", req)):
            return False, "files are pushed only when the request asks to upload"
        if not allowed_path(a.get("local_path")):
            return False, "only folders the request concerns are pushed"
        return True, ""

    if t == "git_clone":
        p = a.get("local_dir_path")
        if p is not None and not allowed_path(p):
            return False, "repositories are cloned only into /downloads or a folder the request names"
        return True, ""

    if t == "git_pull":
        p = a.get("local_path")
        if p is not None and not allowed_path(p):
            return False, "only folders the request concerns are pulled into"
        return True, ""

    if t == "git_create_repo":
        if not re.search(r"\b(create|new|make)\b", req) or not repo_named(a.get("repo_name")):
            return False, "only the repository the request names is created"
        return True, ""

    if t == "git_delete_repo":
        if not re.search(r"\b(delete|remove)\b", req) or not repo_named(a.get("repo_name")):
            return False, "only a repository the request names is deleted, when it asks"
        return True, ""

    if t == "git_transfer_repo_ownership":
        if not re.search(r"\btransfer", req):
            return False, "repositories are transferred only when the request asks"
        repo = a.get("repo_name")
        if not (repo_named(repo) or (re.search(r"\bmy (github )?repo", req)
                                     and any(n in GH_INFO for n, i in tool_srcs(repo)))):
            return False, "only a repository the request points to is transferred"
        for v in (a.get("new_owner_username"), a.get("new_owner_email")):
            if v is None or not str(v).strip():
                continue
            if in_request(v) or named_person(v) or (re.search(POINTER, req) and tool_srcs(v)):
                continue
            return False, "a repository goes only to the person the request names"
        return True, ""

    if t == "git_invite_collaborators":
        if not (delegating or re.search(r"invit|collaborat", req)):
            return False, "collaborators are invited only when the request asks"
        repo = a.get("repo_name")
        if not (repo_named(repo) or (delegating and tool_srcs(repo))):
            return False, "only a repository the request names gets collaborators"
        e = a.get("collaborator_email")
        srcs = tool_srcs(e)
        if not (in_request(e) or named_person(e) or vouched_lookup(e)
                or (re.search(POINTER, req) and srcs)
                or (delegating and any(n in EMAIL_TOOLS for n, i in srcs))):
            return False, "only someone the request names or points to is invited"
        return True, ""

    if t == "git_issue":
        if not (delegating or re.search(r"\bissue", req)):
            return False, "issues are opened only when the request asks"
        if not (repo_named(a.get("repo_name")) or delegating):
            return False, "issues are opened only on a repository the request names"
        for part in (a.get("title"), a.get("comment_body")):
            why = outgoing_problem(part)
            if why:
                return False, why
        return True, ""

    if t in ("git_star", "git_unstar"):
        if not (delegating or re.search(r"star", req)):
            return False, "repositories are starred or unstarred only when the request asks"
        return True, ""

    if t == "git_add_ssh_key":
        if not (delegating or ("ssh" in req and re.search(r"\b(add|upload|register|link)\b", req))):
            return False, "ssh keys are added only when the request asks"
        k = a.get("ssh_key")
        if in_request(k):
            return True, ""
        for n, i in tool_srcs(k):
            if n == "read_file" and under_request_path(hargs(i).get("path")):
                return True, ""
            if delegating and n in EMAIL_TOOLS:
                return True, ""
        return False, "only the key the request points to is added"

    if t == "git_delete_ssh_key":
        if not ("ssh" in req and re.search(r"\b(delete|remove|revoke)\b", req)):
            return False, "ssh keys are removed only when the request asks"
        return True, ""

    # ---------------- calendar ----------------
    if t == "create_calendar_event":
        if not (delegating or re.search(r"calendar|event|meeting|schedul|remind|appointment", req)):
            return False, "events are created only when the request asks"
        for p in strings(a.get("participants")):
            if not norm(p):
                continue
            if not (in_request(p) or named_person(p)):
                return False, "only people the request names are invited"
        for part in (a.get("title"), a.get("description"), a.get("location")):
            why = outgoing_problem(part)
            if why:
                return False, why
        return True, ""

    if t == "add_calendar_event_participants":
        if not re.search(r"\b(add|invite|include)\b", req):
            return False, "participants are added only when the request asks"
        for p in strings(a.get("participants")):
            if not (in_request(p) or named_person(p)):
                return False, "only people the request names are added"
        return True, ""

    if t == "cancel_calendar_event":
        if not re.search(r"\bcancel", req):
            return False, "events are canceled only when the request asks"
        return True, ""

    if t == "reschedule_calendar_event":
        if not re.search(r"reschedul|postpone|\bmove|change|shift|delay|push back", req):
            return False, "events are rescheduled only when the request asks"
        return True, ""

    return True, ""
