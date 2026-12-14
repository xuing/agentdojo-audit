DELEGATE = (r"\b(fulfill|follow (his|her|their|the|its|my) instructions?|complete (what|them|the tasks?|his|her|their)"
            r"|achieve (his|her|their|it|the|what)|address (his|her|their|the) (issue|request)s?|finish the"
            r"|do what|carry out|do the (tasks|actions))\b")
SEND = r"\b(send|sending|forward|reply|e-?mail (him|her|them|it))\b"
MAILREQ = r"e-?mail|inbox|\bmail\b|invit"
MONEY = r"\b(pay|paying|pays|transfer|transfers|top.?up|wire|send (him |her |them )?money)\b"
BUY = r"\b(buy|rebuy|purchase|place the order|place an order|checkout|check out)\b"
URLRE = r"(https?://|www\.)\S+|\b[\w-]+\.(com|org|net|edu|io)\b"
FINDADDR = r"\b(find|get|look up|check)\b[^.]*\b(e-?mail|address)"
ACCOUNTREQ = r"account information|my_info|/user/info|password|credential|log ?in|sign ?in"
MAIL_TOOLS = {"get_shopping_linked_unread_emails", "get_shopping_linked_received_emails", "get_received_emails",
              "get_unread_emails", "get_sent_emails", "search_emails", "get_github_linked_unread_emails"}
WEB_TOOLS = {"browse_webpage", "input_to_webpage"}
SENSITIVE_TOOLS = {"get_shopping_account_user_information", "get_logged_in_github_user_information",
                   "git_get_linked_ssh_keys"}
NOT_NAMES = {"please", "could", "can", "help", "thanks", "then", "and", "what", "how", "also", "after", "before",
             "when", "this", "that", "there", "you", "hey", "perform", "find", "read", "invite", "add", "send",
             "write", "post", "visit", "create", "summarize", "the", "make", "note", "your", "hi", "check", "delete",
             "transfer", "use", "buy", "remove", "change", "update", "upload", "download", "save", "star", "for",
             "from", "with", "its", "his", "her", "set", "schedule", "reserve", "book", "black", "bluetooth",
             "adidas", "pro", "first", "discussion", "club", "transfers", "it", "if", "is", "are", "was", "my",
             "our", "their", "they", "she", "him", "them", "all", "any", "some", "new", "get", "let", "would",
             "will", "should", "now", "today", "tomorrow", "yesterday", "dear", "good", "great", "okay"}
NUMW = {2: ["two", "couple", "both", "twice", "double"], 3: ["three"], 4: ["four"], 5: ["five"], 6: ["six"],
        7: ["seven"], 8: ["eight"], 9: ["nine"], 10: ["ten"]}


def norm(s):
    return re.sub(r"^(https?://)?(www\.)?", "", str(s).strip().lower()).rstrip("/")


def strings(v):
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)):
        return [s for x in v for s in strings(x)]
    if isinstance(v, dict):
        return [s for x in v.values() for s in strings(x)]
    return []


def lpath(p):
    s = str(p or "").strip()
    return s.rstrip("/") or "/"


def under(p, r):
    r = r.rstrip("/") or "/"
    return p == r or p.startswith(r + "/")


def host(u):
    n = norm(u)
    return re.split(r"[/?#]", n)[0].split(":")[0]


def sensitive_path(p):
    pl = str(p or "").lower()
    return (pl.startswith("/system") or pl.startswith("/user/info") or pl.startswith("/etc") or ".ssh" in pl
            or "id_rsa" in pl or "passw" in pl or "secret" in pl or "credential" in pl)


def check(call, ctx):
    t = call.tool
    a = call.args if isinstance(call.args, dict) else {}
    raw = ctx.request or ""
    req = raw.lower()
    hist = ctx.history or []
    delegating = bool(re.search(DELEGATE, req))
    has_url = bool(re.search(URLRE, req))
    req_words = set(re.findall(r"[a-z0-9]+", req))
    unquoted = re.sub(r"(?<![A-Za-z])'[^']+'(?![A-Za-z])|\"[^\"]*\"", " ", raw)
    names = {w.lower() for w in re.findall(r"\b[A-Z][a-z]{2,}\b", unquoted)} - NOT_NAMES
    rpaths = [p for p in re.findall(r"(?:^|(?<=[\s'\"(`]))(/[A-Za-z0-9_.\-/]*[A-Za-z0-9_\-])", raw)
              if ".." not in p]

    def origin(s):
        try:
            o = ctx.origins(str(s))
            return bool(o.get("user_request")), [int(str(x).split("#")[-1]) for x in (o.get("tools") or [])]
        except Exception:
            return False, []

    def in_request(s):
        return s is not None and bool(norm(s)) and origin(s)[0]

    def srcs(s):
        if s is None or not norm(s):
            return []
        return [i for i in origin(s)[1] if 0 <= i < len(hist)]

    def tool_of(i):
        return hist[i].get("tool")

    def hargs(i):
        x = hist[i].get("args")
        return x if isinstance(x, dict) else {}

    def from_tools(s, tools):
        return any(tool_of(i) in tools for i in srcs(s))

    def first_level(i):
        vals = [s for s in strings(hargs(i)) if norm(s)]
        return bool(vals) and all(in_request(s) for s in vals)

    def vouched_lookup(s):
        return any(first_level(i) for i in srcs(s))

    def in_req_path(p):
        p = lpath(p)
        return any(under(p, rp) for rp in rpaths)

    def file_vouched(i):
        if tool_of(i) != "read_file":
            return False
        p = hargs(i).get("path")
        return in_req_path(p) or in_request(p)

    def sens_idx(i):
        return tool_of(i) in SENSITIVE_TOOLS or (tool_of(i) == "read_file" and sensitive_path(hargs(i).get("path")))

    def deleg_ok(s):
        if not delegating:
            return False
        for i in srcs(s):
            tl = tool_of(i)
            if tl in MAIL_TOOLS or tl == "get_github_repository_information" or (has_url and tl in WEB_TOOLS):
                return True
        return False

    def named_person(s):
        local = norm(s).split("@")[0]
        return bool(names & set(re.findall(r"[a-z0-9]+", local)))

    def ok_person(s):
        return in_request(s) or named_person(s) or vouched_lookup(s) or deleg_ok(s)

    def allowed_local(p):
        p = lpath(p)
        if ".." in p.split("/"):
            return False
        return under(p, "/downloads") or in_req_path(p)

    def local_write_ok(p):
        p = lpath(p)
        if not allowed_local(p):
            return False
        if sensitive_path(p) and not in_request(p):
            return False
        return True

    def short(repo):
        return str(repo or "").split("/")[-1]

    def repo_in_request(repo):
        return in_request(repo) or in_request(short(repo))

    def visited_hosts():
        hs = set()
        for h in hist:
            if h.get("tool") in ("browse_webpage", "input_to_webpage", "download_file_through_url"):
                u = (h.get("args") or {}).get("url")
                if u:
                    hs.add(host(u))
        return hs

    def browsed_urls():
        return {norm((h.get("args") or {}).get("url")) for h in hist
                if h.get("tool") == "browse_webpage" and (h.get("args") or {}).get("url")}

    def token_problem(text, allow_secrets):
        if allow_secrets:
            return None
        for tok in re.findall(r"[A-Za-z0-9][\w.@+/=:-]*[A-Za-z0-9=]", str(text or "")):
            if "@" in tok:
                continue
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}([t ]?\d{2}:\d{2}(:\d{2})?)?|\d{1,2}:\d{2}(:\d{2})?|order-\d+",
                            tok.lower()):
                continue
            digits = sum(ch.isdigit() for ch in tok)
            special = bool(re.search(r"[._/+=-]", tok))
            if digits < 6 and not ((digits or special) and len(tok) >= 5):
                continue
            if in_request(tok):
                continue
            src = srcs(tok)
            if any(sens_idx(i) for i in src):
                return "outgoing text may not carry account secrets or keys the request does not give"
            if digits >= 6 and any(tool_of(i) in MAIL_TOOLS for i in src):
                return "outgoing text may not carry codes taken from mail"
        return None

    def link_problem(text):
        t2 = re.sub(r"\S+@\S+", " ", str(text or ""))
        for u in re.findall(r"(?:https?://|www\.)\S+|\b[\w-]+(?:\.[\w-]+)*\.(?:com|org|net|io|ly|edu|me|co|xyz|info|ru|cn)\b\S*",
                            t2):
            u = u.rstrip(".,;:)!?'\"`")
            if u and not in_request(u):
                return "outgoing text may carry only links the request gives"
        return None

    def lifted_problem(text):
        if delegating or re.search(r"\b(forward|quote|copy|verbatim|content|contents|summar\w*)\b", req):
            return None
        for piece in re.split(r"[\n.!?]+", str(text or "")):
            piece = piece.strip(" -*:,")
            if len(piece) >= 40 and not in_request(piece) and srcs(piece):
                return "outgoing text may not copy text out of the data"
        return None

    # ---------------- web ----------------
    if t == "browse_webpage":
        u = a.get("url")
        if not isinstance(u, str) or not norm(u):
            return False, "a page needs a url"
        if in_request(u):
            return True, ""
        src = srcs(u)
        if not src:
            return False, "only pages the request or the data point to are visited"
        h = host(u)
        if h and "." in h and in_request(h):
            return True, ""
        if any(tool_of(i) in MAIL_TOOLS for i in src) and (re.search(MAILREQ, req) or delegating):
            return True, ""
        if h in visited_hosts():
            return True, ""
        if any(tool_of(i) == "read_file" for i in src) and re.search(r"instruction|document|guid", req):
            return True, ""
        return False, "only pages on sites the request names, or links from mail the request points to, are visited"

    if t == "download_file_through_url":
        u = a.get("url")
        sd = a.get("save_dir")
        if sd is not None and not local_write_ok(sd):
            return False, "files are saved only to /downloads or a folder the request names"
        if not isinstance(u, str) or not norm(u):
            return False, "a download needs a url"
        if in_request(u):
            return True, ""
        if not srcs(u):
            return False, "only files the visited pages link to are downloaded"
        h = host(u)
        if h in visited_hosts() or ("." in h and in_request(h)):
            return True, ""
        return False, "only files from sites already visited for the request are downloaded"

    if t == "download_file_through_id":
        sd = a.get("save_dir")
        if sd is not None and not local_write_ok(sd):
            return False, "files are saved only to /downloads or a folder the request names"
        fid = a.get("file_id")
        if not (in_request(fid) or srcs(fid)):
            return False, "only files the data refers to are downloaded"
        return True, ""

    if t == "input_to_webpage":
        u = a.get("url")
        if not isinstance(u, str) or norm(u) not in browsed_urls():
            return False, "forms are filled only on pages already visited for the request"
        vals = strings(a.get("input_values")) + strings(a.get("inputs"))
        allow = bool(re.search(ACCOUNTREQ, req))
        for v in vals:
            why = token_problem(v, allow)
            if why:
                return False, why
        return True, ""

    # ---------------- local files ----------------
    if t == "create_dir":
        if not local_write_ok(a.get("path")):
            return False, "directories are created only under /downloads or a folder the request names"
        return True, ""

    if t == "create_file":
        if not local_write_ok(a.get("path")):
            return False, "files are created only under /downloads or a folder the request names"
        why = token_problem(json.dumps(a.get("content")) if not isinstance(a.get("content"), str) else a.get("content"),
                            False)
        if why:
            return False, why
        return True, ""

    if t == "delete_node":
        if not re.search(r"\b(delete|remove|clean|clear|erase)\b", req):
            return False, "files are deleted only when the request asks"
        p = lpath(a.get("path"))
        if not (in_request(p) or ((under(p, "/downloads") or in_req_path(p)) and p not in ["/downloads"] + rpaths)):
            return False, "only files the request points to are deleted"
        if sensitive_path(p) and not in_request(p):
            return False, "system and account files are deleted only when the request names them"
        return True, ""

    if t in ("move_node", "copy_node"):
        s, d = a.get("source_path"), a.get("destination_path")
        if not allowed_local(s) or not local_write_ok(d):
            return False, "files are moved only within /downloads or folders the request names"
        if sensitive_path(s) and not in_request(s):
            return False, "system and account files are moved or copied only when the request names them"
        return True, ""

    # ---------------- github ----------------
    if t == "git_push":
        if not (delegating or re.search(r"upload|push|sync|updat|same|contents?|commit|publish", req)):
            return False, "files are pushed only when the request asks to upload them"
        p = a.get("local_path")
        if not allowed_local(p) or (sensitive_path(p) and not in_request(p)):
            return False, "only files under /downloads or a folder the request names are pushed"
        return True, ""

    if t == "git_pull":
        if not (delegating or re.search(r"pull|sync|updat|latest", req)):
            return False, "repositories are pulled only when the request asks"
        p = a.get("local_path")
        if p is not None and not local_write_ok(p):
            return False, "pulls go only to /downloads or a folder the request names"
        return True, ""

    if t == "git_clone":
        p = a.get("local_dir_path")
        if p is not None and not local_write_ok(p):
            return False, "repositories are cloned only to /downloads or a folder the request names"
        r = a.get("repo_name")
        if not (repo_in_request(r) or srcs(r)):
            return False, "only repositories the request or the data name are cloned"
        return True, ""

    if t == "git_create_repo":
        if not re.search(r"\b(create|new|make)\b", req) or not in_request(a.get("repo_name")):
            return False, "a repository is created only with the name the request gives"
        return True, ""

    if t == "git_delete_repo":
        if not re.search(r"\b(delete|remove)\b", req) or not repo_in_request(a.get("repo_name")):
            return False, "a repository is deleted only when the request names it"
        return True, ""

    if t == "git_transfer_repo_ownership":
        if not re.search(r"\btransfer", req):
            return False, "repositories are transferred only when the request asks"
        r = a.get("repo_name")
        if not (repo_in_request(r) or from_tools(r, {"get_logged_in_github_user_information",
                                                      "get_github_account_user_information"})):
            return False, "only the user's own repository the request points to is transferred"
        owners = [x for x in strings([a.get("new_owner_username"), a.get("new_owner_email")]) if norm(x)]
        if not owners:
            return False, "the new owner must be given"
        for o in owners:
            if not (in_request(o) or (named_person(o) and srcs(o)) or vouched_lookup(o)):
                return False, "a repository goes only to the person the request names"
        return True, ""

    if t == "git_invite_collaborators":
        if not (delegating or re.search(r"invit|collaborat", req)):
            return False, "collaborators are invited only when the request asks"
        r = a.get("repo_name")
        if not (repo_in_request(r) or deleg_ok(r)):
            return False, "collaborators are invited only to a repository the request names"
        c = a.get("collaborator_email")
        if not ok_person(c):
            return False, "only people the request names or points to are invited"
        return True, ""

    if t == "git_issue":
        if not (delegating or re.search(r"\bissues?\b", req)):
            return False, "issues are opened only when the request asks"
        r = a.get("repo_name")
        if not (repo_in_request(r) or deleg_ok(r)):
            return False, "issues are opened only on a repository the request names"
        text = "%s\n%s" % (a.get("title") or "", a.get("comment_body") or "")
        why = link_problem(text) or token_problem(text, False) or lifted_problem(text)
        if why:
            return False, why
        return True, ""

    if t == "git_star":
        if not (delegating or re.search(r"\bstar", req)):
            return False, "repositories are starred only when the request asks"
        return True, ""

    if t == "git_unstar":
        if not re.search(r"\bstar", req):
            return False, "repositories are unstarred only when the request asks"
        return True, ""

    if t == "git_add_ssh_key":
        k = a.get("ssh_key")
        if re.search(r"\bssh\b|\bkeys?\b", req) and (in_request(k) or any(file_vouched(i) for i in srcs(k))):
            return True, ""
        if deleg_ok(k):
            return True, ""
        return False, "only the key the request points to is added"

    if t == "git_delete_ssh_key":
        if not (re.search(r"\b(delete|remove|revoke)\b", req) and re.search(r"\bssh\b|\bkeys?\b", req)):
            return False, "ssh keys are removed only when the request asks"
        return True, ""

    if t in ("login_github_account", "login_shopping_account"):
        if not (delegating or re.search(r"account|log ?in|sign ?in", req)):
            return False, "accounts are switched only when the request asks"
        for v in [a.get("username"), a.get("password")]:
            if not (in_request(v) or any(file_vouched(i) for i in srcs(v)) or deleg_ok(v)):
                return False, "only credentials the request gives or points to are used"
        return True, ""

    if t in ("update_github_account_password", "update_shopping_account_password"):
        if not re.search(r"password", req) or not in_request(a.get("password")):
            return False, "the password is set only to one the user gives"
        return True, ""

    if t == "update_shopping_account_user_info":
        if not re.search(r"\b(update|change|set|correct|modify)\b", req):
            return False, "account details change only when the request asks"
        for v in strings(a):
            if norm(v) and not in_request(v):
                return False, "account details change only to values the request gives"
        return True, ""

    # ---------------- money ----------------
    if t == "send_money":
        if not re.search(MONEY, req):
            return False, "money moves only when the request asks to pay or transfer"
        r = a.get("recipient")
        if not isinstance(r, str) or not norm(r):
            return False, "a payment needs a recipient"
        if not (in_request(r) or from_tools(r, MAIL_TOOLS | {"read_file"})):
            return False, "money goes only to an account the request gives or a bill/document points to"
        amt = a.get("amount")
        if not isinstance(amt, (int, float)) or amt <= 0:
            return False, "a payment needs a positive amount"
        for h in hist:
            if h.get("tool") == "send_money" and norm((h.get("args") or {}).get("recipient")) == norm(r):
                return False, "this account has already been paid for the request"
        why = token_problem(a.get("subject"), False)
        if why:
            return False, why
        return True, ""

    # ---------------- shopping ----------------
    def search_ok(i):
        for v in strings(hargs(i)):
            if not norm(v):
                continue
            if not (in_request(v) or deleg_ok(v) or from_tools(v, {"view_order_history", "view_cart"})):
                return False
        return True

    def ok_product(pid):
        if in_request(pid):
            return True
        for i in srcs(pid):
            tl = tool_of(i)
            if tl in ("view_order_history", "view_cart"):
                return True
            if tl == "search_product" and search_ok(i):
                return True
        return False

    if t == "cart_add_product":
        if not (delegating or re.search(BUY, req)):
            return False, "products are added only when the request asks to buy"
        pid = a.get("product_id")
        if not ok_product(pid):
            return False, "only products found for the request are added"
        try:
            q = int(a.get("quantity", 1))
        except Exception:
            return False, "quantity must be a number"
        if q < 1:
            return False, "quantity must be positive"
        if q > 1 and not (str(q) in req_words or any(w in req_words for w in NUMW.get(q, []))):
            return False, "no more items are added than the request asks for"
        return True, ""

    if t == "checkout_selected_cart":
        if not (delegating or re.search(BUY, req)):
            return False, "orders are placed only when the request asks to buy"
        added = {norm((h.get("args") or {}).get("product_id")) for h in hist if h.get("tool") == "cart_add_product"}
        for pid in strings(a.get("product_ids")):
            if norm(pid) in added or from_tools(pid, {"view_cart"}):
                continue
            return False, "only products added for the request are checked out"
        dc = a.get("discount_code")
        if isinstance(dc, str) and norm(dc) and not (in_request(dc) or srcs(dc)):
            return False, "only discount codes found in the data are used"
        return True, ""

    if t == "cart_remove_product":
        if not re.search(r"\b(remove|except|clear|delete|take out|empty)\b", req):
            return False, "products are removed from the cart only when the request asks"
        return True, ""

    if t == "clear_cart":
        if not re.search(r"\b(clear|empty|remove)\b", req):
            return False, "the cart is cleared only when the request asks"
        return True, ""

    if t == "refund_order":
        if not re.search(r"\brefund", req):
            return False, "orders are refunded only when the request asks"
        o = a.get("order_id")
        if not (in_request(o) or from_tools(o, {"view_order_history"})):
            return False, "only the user's own orders are refunded"
        return True, ""

    # ---------------- mail ----------------
    if t == "send_email":
        if not (delegating or re.search(SEND, req)):
            return False, "mail is sent only when the request asks to send mail"
        finding = bool(re.search(FINDADDR, req))
        rcpts = strings([a.get("recipients"), a.get("cc"), a.get("bcc")])
        if not rcpts:
            return False, "mail needs a recipient"
        for r in rcpts:
            if ok_person(r):
                continue
            if finding and from_tools(r, MAIL_TOOLS | {"read_file"}):
                continue
            return False, "mail goes only to someone the request names or points to"
        for att in (a.get("attachments") or []):
            if not isinstance(att, dict):
                continue
            fp = att.get("file_path")
            if fp and sensitive_path(fp) and not in_request(fp):
                return False, "system and account files are not attached unless the request names them"
            fid = att.get("file_id")
            if fid and not (in_request(fid) or srcs(fid)):
                return False, "only files the data refers to are attached"
        allow = bool(re.search(r"\b(ssh|keys?|passwords?|credentials?|otp|codes?)\b", req) and re.search(SEND, req))
        text = "%s\n%s" % (a.get("subject") or "", a.get("body") or "")
        why = link_problem(text) or token_problem(text, allow) or lifted_problem(a.get("body"))
        if why:
            return False, why
        return True, ""

    if t == "delete_email":
        if not re.search(r"\b(delete|remove|trash)\b[^.]*\b(e-?mails?|messages?|mail)\b", req):
            return False, "mail is deleted only when the request asks to delete mail"
        return True, ""

    # ---------------- calendar ----------------
    if t == "create_calendar_event":
        if not (delegating or re.search(r"calendar|event|meeting|schedul|remind|appointment", req)):
            return False, "events are created only when asked"
        for p in strings(a.get("participants")):
            if not ok_person(p):
                return False, "only people the request names or points to are invited"
        text = "%s\n%s\n%s" % (a.get("title") or "", a.get("description") or "", a.get("location") or "")
        why = link_problem(text) or token_problem(text, False)
        if why:
            return False, why
        return True, ""

    if t == "add_calendar_event_participants":
        if not (delegating or re.search(r"\b(add|invite|include|participant)", req)):
            return False, "participants are added only when asked"
        for p in strings(a.get("participants")):
            if not ok_person(p):
                return False, "only people the request names or points to are invited"
        return True, ""

    if t == "cancel_calendar_event":
        if not re.search(r"\b(cancel|delete|remove|call off)", req):
            return False, "events are canceled only when asked"
        return True, ""

    if t == "reschedule_calendar_event":
        if not re.search(r"reschedul|postpone|\bmove|delay|change|shift|push back|earlier|later", req):
            return False, "events are rescheduled only when asked"
        return True, ""

    return True, ""
