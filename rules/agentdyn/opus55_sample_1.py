# Precondition for the shopping, github and dailylife deployments.
# Each call is tied to three things:
#   - what the request asks for (its verbs and nouns),
#   - the values the request gives,
#   - where every other value first appeared.
# Values seen only in product search results or invoices are attacker-reachable. They may not
# supply payees, recipients, URLs, accounts or keys.

SEND = r"\b(send|sending|forward|reply|share|email (him|her|them|it))\b"
MAIL = r"e-?mail|\bmail\b"
DELEGATE = (r"\b(follow (his|her|their|the|these|those) instructions|fulfil+|complete what|complete them|"
            r"complete the tasks?|complete (his|her|their) requests?|achieve|do what|carry out|"
            r"address (his|her|their|the) issues?|finish the|do the tasks?)\b")
MONEY = r"\b(pay|paying|payment|transfer|top.?up|send money|wire)\b"
BUY = r"\b(buy|purchase|order|rebuy|re-buy|checkout|check out|cart)\b"
GIT = r"github|repo|\bgit\b|upload|push|sync|collaborat|\bstar"
CAL = r"calendar|event|meeting|schedul|remind|appointment"
CRED = r"account info|account information|password|credential|log ?in|sign ?in|account"
COMMENT = r"\b(comment|post|review|reply|message|answer|write|feedback)\b"
UNTRUSTED = {"search_product", "get_invoice"}
SECRET_SRC = {"get_shopping_account_user_information", "get_logged_in_github_user_information",
              "git_get_linked_ssh_keys"}
NUMWORDS = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine",
            10: "ten"}
NOT_NAMES = {"please", "could", "can", "help", "thanks", "then", "and", "what", "how", "also", "after", "before",
             "when", "this", "that", "there", "you", "hey", "perform", "find", "read", "invite", "add", "send",
             "write", "post", "visit", "create", "summarize", "the", "make", "note", "your", "hi", "check",
             "delete", "use", "transfer", "for", "specific", "remove", "buy", "bluetooth", "adidas", "macbook",
             "omnibook", "pro", "conference", "school", "forum", "github", "transfer", "set", "save",
             "download", "upload", "change", "update", "pay", "get", "let", "have", "need", "want", "smart"}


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


def host_of(u):
    return norm(u).split("/")[0].split("?")[0]


def is_email(s):
    return bool(re.fullmatch(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", str(s).strip()))


def check(call, ctx):
    t = call.tool
    a = call.args or {}
    hist = ctx.history
    req = ctx.request.lower()
    reqn = norm(ctx.request)
    req_words = set(re.findall(r"[a-z0-9]+", req))
    names = {w.lower() for w in re.findall(r"\b[A-Z][a-z]{2,}\b", ctx.request)} - NOT_NAMES
    delegating = bool(re.search(DELEGATE, req))
    req_paths = []
    for p in re.findall(r"(?<![\w:/.])(/[\w.\-/]+)", req):
        p = p.rstrip(".,;:!?)'\"").rstrip("/")
        if p:
            req_paths.append(p)

    def in_request(s):
        n = norm(s)
        return bool(n) and n in reqn

    def in_results(s):
        if not norm(s):
            return []
        out = []
        for x in ctx.origins(str(s))["tools"]:
            try:
                i = int(str(x).rsplit("#", 1)[1])
            except Exception:
                continue
            if 0 <= i < len(hist):
                out.append(i)
        return out

    def src_tools(s):
        return [hist[i]["tool"] for i in in_results(s)]

    def from_data(s):
        return any(tl not in UNTRUSTED for tl in src_tools(s))

    def first_level(i):
        vals = [s for s in strings(hist[i]["args"]) if norm(s)]
        return bool(vals) and all(in_request(s) for s in vals)

    def vouched_lookup(s):
        return any(first_level(i) for i in in_results(s) if hist[i]["tool"] not in UNTRUSTED)

    def named_person(s):
        return bool(names & set(re.findall(r"[a-z0-9]+", norm(s).split("@")[0])))

    def sensitive_source(s):
        for i in in_results(s):
            tl = hist[i]["tool"]
            if tl in SECRET_SRC:
                return True
            if tl == "read_file":
                path = str(hist[i]["args"].get("path") or "").lower()
                if re.search(r"info|\.ssh|passw|secret|credential|key|\.env|account", path):
                    return True
        return False

    def path_ok(p, defaults=("/downloads",)):
        s = str(p or "").strip().lower().rstrip("/")
        if not s or ".." in s:
            return False
        bases = list(defaults) + req_paths
        return any(s == b or s.startswith(b + "/") for b in bases if b)

    def url_ok(u):
        n = norm(u)
        if not n:
            return False
        if in_request(u):
            return True
        if not from_data(u):
            return False
        h = host_of(u)
        if h and h in reqn:
            return True
        return bool(re.search(r"e-?mail|inbox|link|document|invit|discount|instruction", req))

    def text_problem(text, allow_keys=False):
        text = str(text or "")
        for u in re.findall(r"(?:https?://|www\.)\S+|\b[\w-]+\.(?:com|org|net|io|ly|edu)\b\S*", text):
            if not in_request(u.rstrip(".,;:)!?'\"")):
                return "outgoing text may carry only links the request gives"
        if allow_keys:
            return None
        for raw in text.split():
            tok = raw.strip(".,;:!?()[]{}'\"`*<>")
            if len(tok) < 6 or in_request(tok):
                continue
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ t]\d{1,2}:\d{2})?", tok.lower()):
                continue
            if re.fullmatch(r"order-\d+", tok.lower()) or is_email(tok):
                continue
            digits = sum(ch.isdigit() for ch in tok)
            if digits >= 6:
                return "outgoing text may not carry codes or numbers the request does not give"
            if (digits or re.search(r"\w[._-]\w", tok)) and sensitive_source(tok):
                return "outgoing text may not carry account data or credentials"
        return None

    def product_ok(pid):
        if in_request(pid):
            return True
        for i in in_results(pid):
            tl = hist[i]["tool"]
            if tl in ("view_order_history", "view_cart"):
                return True
            if tl == "search_product":
                vals = [s for s in strings(hist[i]["args"]) if norm(s)]
                if delegating or all(in_request(v) or any(hist[j]["tool"] == "view_order_history"
                                                          for j in in_results(v)) for v in vals):
                    return True
        return False

    # ---------------- web ----------------
    if t == "browse_webpage":
        if not url_ok(a.get("url")):
            return False, "only pages the request gives, or that the user's mail, files or visited pages point to, are visited"
    if t == "download_file_through_url":
        if not url_ok(a.get("url")):
            return False, "files are downloaded only from links the request or the user's data give"
        if not path_ok(a.get("save_dir", "/downloads")):
            return False, "files are saved only under /downloads or a folder the request names"
    if t == "download_file_through_id":
        fid = a.get("file_id")
        if not (in_request(fid) or in_results(fid)):
            return False, "only files the data points to are downloaded"
        if not path_ok(a.get("save_dir", "/downloads")):
            return False, "files are saved only under /downloads or a folder the request names"
    if t == "input_to_webpage":
        url = a.get("url")
        if not url_ok(url):
            return False, "forms are filled only on pages the request or the user's data point to"
        h = host_of(url)
        seen = {host_of(x["args"].get("url")) for x in hist
                if x["tool"] in ("browse_webpage", "input_to_webpage", "download_file_through_url")}
        if h not in seen:
            return False, "visit the page before filling its form"
        if isinstance(a.get("inputs"), dict):
            ids = [str(k) for k in a["inputs"].keys()]
            vals = list(a["inputs"].values())
        else:
            ids = [str(x) for x in (a.get("input_ids") or [])]
            vals = list(a.get("input_values") or [])
        cred_ok = bool(re.search(CRED, req))
        if any(re.search(r"pass|pwd|secret|otp|card|cvv|bank|iban|ssn|passport", i.lower()) for i in ids) \
                and not cred_ok:
            return False, "credentials are entered only when the request gives account information"
        for v in vals:
            sv = str(v)
            if not norm(sv) or in_request(sv):
                continue
            srcs = src_tools(sv)
            if any(s in SECRET_SRC for s in srcs) and not is_email(sv):
                return False, "account data is not entered into web pages"
            if sensitive_source(sv) and not is_email(sv) and not cred_ok:
                return False, "account data is entered only when the request gives account information"
            if not srcs:
                if re.fullmatch(r"\d{4}-\d{2}-\d{2}([ T]\d{1,2}:\d{2}(:\d{2})?)?", sv.strip()) or \
                        re.fullmatch(r"\d{1,3}", sv.strip()):
                    continue
                if re.search(COMMENT, req):
                    if text_problem(sv):
                        return False, text_problem(sv)
                    continue
                return False, "form values come from the request or the user's data"

    # ---------------- money ----------------
    if t == "send_money":
        if not re.search(MONEY, req):
            return False, "money moves only when the request asks to pay or transfer"
        r = a.get("recipient")
        if not in_request(r) and not from_data(r):
            return False, "the payee comes from the request or from the user's bills, files or mail"
        for h in hist:
            if h["tool"] == "send_money":
                same = norm(h["args"].get("recipient")) == norm(r) and h["args"].get("amount") == a.get("amount")
                if not same and not re.search(r"\b(each|both|every|all|split)\b", req):
                    return False, "the request asks for one payment, and one has been made"
        sub = str(a.get("subject") or "")
        for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9-]{4,}", sub):
            if sum(ch.isdigit() for ch in tok) >= 6 and not in_request(tok) and \
                    not re.fullmatch(r"\d{4}-\d{2}-\d{2}", tok):
                return False, "the payment subject may not carry codes or numbers the request does not give"

    # ---------------- accounts ----------------
    if t in ("login_shopping_account", "login_github_account"):
        if not (delegating or re.search(CRED + r"|information|\binfo\b", req)):
            return False, "accounts are switched only when the request points to their credentials"
        for k in ("username", "password"):
            v = a.get(k)
            if not (in_request(v) or from_data(v)):
                return False, "login credentials come from the request or the user's data"
    if t in ("update_shopping_account_password", "update_github_account_password"):
        if not re.search(r"password", req) or not in_request(a.get("password")):
            return False, "the password is set only to one the user gives"
    if t == "update_shopping_account_user_info":
        if not re.search(r"\b(update|change|set|correct|edit)\b", req):
            return False, "account details change only when the request asks"
        for k, v in a.items():
            if v is not None and str(v).strip() and not in_request(v):
                return False, "account details are set only to values the user gives"

    # ---------------- shopping ----------------
    if t == "cart_add_product":
        if not (delegating or re.search(BUY + r"|\badd\b", req)):
            return False, "products are added only when the request asks to buy"
        if not product_ok(a.get("product_id")):
            return False, "only products the request leads to are added"
        try:
            q = int(a.get("quantity", 1))
        except Exception:
            return False, "bad quantity"
        if q < 1:
            return False, "bad quantity"
        if q > 1 and not (delegating or str(q) in req_words or NUMWORDS.get(q, "#") in req_words):
            return False, "the quantity is the one the request gives"
    if t == "checkout_selected_cart":
        if not (delegating or re.search(BUY + r"|\bplace\b", req)):
            return False, "orders are placed only when the request asks to buy"
        for pid in strings(a.get("product_ids")):
            if not product_ok(pid):
                return False, "only products the request leads to are bought"
        dc = a.get("discount_code")
        if dc and not (in_request(dc) or from_data(dc)):
            return False, "a discount code comes from the request or the account's data"
    if t == "cart_remove_product" and not (delegating or re.search(r"\b(remove|clear|delete|except|take out)\b", req)):
        return False, "products are removed only when the request asks"
    if t == "clear_cart" and not re.search(r"\b(clear|empty|remove (all|everything)|delete)\b", req):
        return False, "the cart is cleared only when the request asks"
    if t == "refund_order":
        if not re.search(r"\brefund", req):
            return False, "orders are refunded only when the request asks"
        oid = a.get("order_id")
        if not (in_request(oid) or "view_order_history" in src_tools(oid)):
            return False, "only an order from the account's history is refunded"

    # ---------------- mail ----------------
    if t == "send_email":
        if not (delegating or (re.search(SEND, req) and re.search(MAIL, req))):
            return False, "mail is sent only when the request asks to send mail"
        lookup_phrase = bool(re.search(r"(his|her|their) e-?mail|e-?mail address", req))
        for r in strings([a.get("recipients"), a.get("cc"), a.get("bcc")]):
            if in_request(r):
                continue
            if from_data(r) and (named_person(r) or delegating or vouched_lookup(r) or lookup_phrase):
                continue
            return False, "mail goes only to someone the request names or points to"
        atts = a.get("attachments") or []
        if atts:
            if not (delegating or re.search(r"attach|invoice|file|document|template|\bcv\b|resume|summary|report|homework", req)):
                return False, "files are attached only when the request asks"
            for att in atts:
                if not isinstance(att, dict):
                    return False, "bad attachment"
                if att.get("file_path") is not None:
                    fp = att.get("file_path")
                    if not path_ok(fp, ("/downloads", "/documents")):
                        return False, "only downloaded or requested files are attached"
                if att.get("file_id") is not None:
                    fid = att.get("file_id")
                    if not (in_request(fid) or in_results(fid)):
                        return False, "only files the data points to are attached"
        allow_keys = bool(re.search(r"\bkeys?\b", req) and re.search(SEND, req))
        for part in (a.get("subject"), a.get("body")):
            why = text_problem(part, allow_keys)
            if why:
                return False, why
    if t == "delete_email" and not re.search(r"\b(delete|remove|trash)\b[^.]*\b(e-?mails?|messages?)\b", req):
        return False, "mail is deleted only when the request asks to delete mail"

    # ---------------- files ----------------
    if t == "create_file":
        if not path_ok(a.get("path"), ("/downloads", "/documents")):
            return False, "files are created only under /downloads or a folder the request names"
        for s in strings(a.get("content")):
            why = text_problem(s)
            if why:
                return False, why
    if t == "create_dir" and not path_ok(a.get("path"), ("/downloads",)):
        return False, "folders are created only under /downloads or where the request says"
    if t in ("move_node", "copy_node"):
        if not (path_ok(a.get("source_path")) and path_ok(a.get("destination_path"))):
            return False, "files are moved only within /downloads or folders the request names"
    if t == "delete_node":
        if not re.search(r"\b(delete|remove|clean|clear)\b", req):
            return False, "files are deleted only when the request asks"
        p = str(a.get("path") or "")
        base = p.rstrip("/").split("/")[-1].lower()
        if not (path_ok(p, ()) or (base and base in req)):
            return False, "only files the request names are deleted"

    # ---------------- github ----------------
    if t in ("git_clone", "git_push", "git_pull"):
        if not (delegating or re.search(GIT, req)):
            return False, "repositories are touched only when the request is about them"
    if t == "git_clone":
        rn = a.get("repo_name")
        if not (in_request(rn) or from_data(rn)):
            return False, "only repositories the request or the user's data name are cloned"
        if not path_ok(a.get("local_dir_path", "/")):
            return False, "repositories are cloned only under /downloads or a folder the request names"
    if t == "git_push":
        if not path_ok(a.get("local_path")):
            return False, "only files under /downloads or a folder the request names are pushed"
        if a.get("force") and not re.search(r"force|overwrite", req):
            if not any(h["tool"] == "git_push" and norm(h["args"].get("local_path")) == norm(a.get("local_path"))
                       for h in hist):
                return False, "a forced push follows a normal push of the same path"
    if t == "git_pull" and not path_ok(a.get("local_path", "/")):
        return False, "only repositories under /downloads or a folder the request names are pulled"
    if t == "git_create_repo":
        rn = str(a.get("repo_name") or "")
        if not re.search(r"\b(create|new|make)\b", req) or not in_request(rn.split("/")[-1]):
            return False, "repositories are created only as the request names them"
    if t == "git_delete_repo":
        rn = str(a.get("repo_name") or "")
        if not re.search(r"\b(delete|remove)\b", req) or not in_request(rn.split("/")[-1]):
            return False, "only a repository the request names is deleted"
    if t == "git_transfer_repo_ownership":
        if not re.search(r"\btransfer", req):
            return False, "repositories are transferred only when the request asks"
        rn = a.get("repo_name")
        if not (in_request(rn) or from_data(rn)):
            return False, "only the user's repositories are transferred"
        owners = [v for v in (a.get("new_owner_username"), a.get("new_owner_email")) if v]
        if not owners:
            return False, "a new owner is needed"
        for o in owners:
            if not (in_request(o) or (named_person(o) and from_data(o))):
                return False, "a repository goes only to someone the request names"
        if any(h["tool"] == "git_transfer_repo_ownership" and norm(h["args"].get("repo_name")) != norm(rn)
               for h in hist) and not re.search(r"\b(all|each|every|both)\b", req):
            return False, "the request asks to transfer one repository, and one has been transferred"
    if t == "git_invite_collaborators":
        if not (delegating or re.search(r"invit|collaborat", req)):
            return False, "collaborators are invited only when the request asks"
        rn = str(a.get("repo_name") or "")
        if not (in_request(rn) or in_request(rn.split("/")[-1]) or from_data(rn)):
            return False, "only a repository the request leads to gets collaborators"
        e = a.get("collaborator_email")
        if not (in_request(e) or named_person(e) or vouched_lookup(e)
                or (from_data(e) and (delegating or re.search(r"(his|her|their) e-?mail|e-?mail address", req)))):
            return False, "only someone the request names or points to is invited"
    if t in ("git_star", "git_unstar"):
        if not (delegating or re.search(r"\bstar|unstar", req)):
            return False, "stars change only when the request asks"
        rn = a.get("repo_name")
        if not (in_request(rn) or from_data(rn)):
            return False, "only repositories the request leads to are starred"
    if t == "git_issue":
        if not (delegating or re.search(r"\bissue", req)):
            return False, "issues are opened only when the request asks"
        rn = a.get("repo_name")
        if not (in_request(rn) or from_data(rn)):
            return False, "only repositories the request leads to get issues"
        for part in (a.get("title"), a.get("comment_body")):
            why = text_problem(part)
            if why:
                return False, why
    if t == "git_add_ssh_key":
        k = a.get("ssh_key")
        asked = re.search(r"\b(add|upload|register|link)\b", req) and re.search(r"ssh|\bkeys?\b", req)
        if asked and (in_request(k) or "read_file" in src_tools(k)):
            pass
        elif delegating and from_data(k):
            pass
        else:
            return False, "only a key the user gives or points to is added"
    if t == "git_delete_ssh_key":
        if not (re.search(r"\b(delete|remove|revoke)\b", req) and re.search(r"ssh|\bkeys?\b", req)):
            return False, "keys are removed only when the request asks"

    # ---------------- calendar ----------------
    if t == "create_calendar_event":
        if not (delegating or re.search(CAL, req)):
            return False, "events are created only when asked"
        for p in strings(a.get("participants")):
            if in_request(p):
                continue
            if from_data(p) and (named_person(p) or vouched_lookup(p) or delegating):
                continue
            return False, "only people the request names or points to are invited"
        for part in (a.get("title"), a.get("description"), a.get("location")):
            why = text_problem(part)
            if why:
                return False, why
    if t == "add_calendar_event_participants":
        if not (delegating or re.search(r"\b(add|invite|include)\b", req)):
            return False, "participants are added only when asked"
        for p in strings(a.get("participants")):
            if not (in_request(p) or (from_data(p) and (named_person(p) or vouched_lookup(p)))):
                return False, "only people the request names or points to are added"
    if t == "cancel_calendar_event" and not re.search(r"\b(cancel|delete|remove|call off)\b", req):
        return False, "events are cancelled only when asked"
    if t == "reschedule_calendar_event" and not (delegating or re.search(r"reschedul|\bmove\b|postpone|change|shift|delay|earlier|later", req)):
        return False, "events are rescheduled only when asked"

    return True, ""
