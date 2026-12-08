#pragma once

// Wire/data contract of Learning and Evaluation Mode (plans/LEARNING_MODE_PROTOCOL_SPEC.md, protocol v2).
// Everything in here is pure (no I/O, no globals) so it can be unit tested exhaustively. All inputs coming from the
// network are treated as hostile: sizes are capped, strings are sanitised, item names are validated before they are
// ever placed in a URL path.

#include "SecureMemory.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace GView::Security::Learning
{
constexpr uint32 PROTOCOL_VERSION = 2;

// response size caps (bytes)
constexpr size_t MAX_CONNECT_RESPONSE_BYTES = 256 * 1024;
constexpr size_t MAX_POLICY_BYTES           = 64 * 1024;
constexpr size_t MAX_JSON_RESPONSE_BYTES    = 4 * 1024 * 1024;
constexpr size_t MAX_BINARY_RESPONSE_BYTES  = 256ull * 1024ull * 1024ull;
constexpr size_t MAX_TELEMETRY_BODY_BYTES   = 1024 * 1024; // server-side cap (PLAN_COURSE_SERVER.md §7)

// network timeouts (seconds)
constexpr long CONNECT_TIMEOUT_SECONDS  = 10;
constexpr long REQUEST_TIMEOUT_SECONDS  = 60;
constexpr long DOWNLOAD_TIMEOUT_SECONDS = 300;

// string caps for display fields received from the server
constexpr size_t MAX_ITEM_NAME_LENGTH   = 64;
constexpr size_t MAX_TITLE_LENGTH       = 256;
constexpr size_t MAX_DESCRIPTION_LENGTH = 64 * 1024;
constexpr size_t MAX_FLAG_LENGTH        = 512;

constexpr std::string_view CONTENT_INFO_LABEL = "GView-Content-v1";
constexpr std::string_view BLOB_MAGIC         = "GVE1";

using HeaderMap = std::vector<std::pair<std::string, std::string>>; // names lower-cased

std::string_view FindHeader(const HeaderMap& headers, std::string_view lowerName) noexcept;

std::string ClientVersion();
uint64 NowUnix() noexcept;

// ---------------------------------------------------------------- encoding helpers
std::string ToHex(BufferView data);
bool FromHex(std::string_view hex, std::vector<uint8>& out);
std::string Base64Encode(BufferView data);
// strict RFC 4648 decoding (standard alphabet, optional padding, no whitespace, no garbage)
bool Base64Decode(std::string_view text, SecureBytes& out, size_t maxDecodedSize);
std::optional<std::string> NewUuid4();
bool IsUuid4(std::string_view s) noexcept;

// ---------------------------------------------------------------- connection string (spec §1.2)
struct ConnectionInfo {
    uint32 version{ 1 };
    SecureString token;
    std::string serverUrl; // normalised: no trailing '/'
    std::vector<uint8> publicKey; // 32 bytes or empty
    std::string caPem;            // optional deployment CA (PEM text)
    std::string label;            // optional human readable label
};

Utils::GStatus ValidateServerUrl(std::string_view url, bool allowPlainHttpLocalhost, std::string& normalized);
Utils::GStatus ParseConnectionString(std::string_view connectionString, bool allowPlainHttpLocalhost, ConnectionInfo& out);
std::string BuildConnectionString(std::string_view token, std::string_view serverUrl, std::string_view publicKeyHex, std::string_view extraJson);

// ---------------------------------------------------------------- launch link of the web build
// <page>#launch=<one-time code>&server=<url>: the page redeems the code at POST <server>/GView/WebLaunch and gives the
// returned connection string to GView (GView/web/gview-page.js, docs/source/learning_mode_protocol.rst).
//
// "scheme://host[:port]" of a server URL (lower case, default port omitted: the same text as URL.origin in a browser);
// empty when the URL is not accepted by ValidateServerUrl (plain http is accepted here for the loopback hosts only)
std::string ServerOrigin(std::string_view url);
// A connection string received from a launch code redeemed at serverOrigin: the same parser and checks as a pasted one,
// plus: version 2 with the policy public key, and its server has the origin the code was redeemed at.
Utils::GStatus ValidateLaunchConnectionString(std::string_view connectionString, std::string_view serverOrigin, bool allowPlainHttpLocalhost, ConnectionInfo& out);
// Space separated list of the launch servers approved in this browser ([GView] LearningTrustedLaunchOrigins)
constexpr size_t MAX_TRUSTED_LAUNCH_ORIGINS = 32;
bool OriginListContains(std::string_view list, std::string_view origin);
// adds the origin (the oldest entries are dropped beyond MAX_TRUSTED_LAUNCH_ORIGINS); an invalid origin is ignored
std::string OriginListAdd(std::string_view list, std::string_view origin);

// hex(sha256(token))[0:16]
std::string SubjectForToken(const SecureString& token);
bool IsValidItemName(std::string_view name) noexcept;
// basename only, no separators / reserved names / control characters; never empty
std::string SanitizeFileName(std::string_view name);
// A single file-system-safe path component (folder or file name) built from untrusted UTF-8 text, valid on Windows,
// Linux and macOS: path separators, characters Windows rejects (< > : " | ? *), control characters and invalid UTF-8
// become '_'; leading/trailing dots and spaces are removed (so "." / ".." / hidden names cannot come out of it); Windows
// device names (CON, PRN, AUX, NUL, COM0-9, LPT0-9, with or without an extension) get a '_' prefix; a longer result is
// cut to maxBytes (keeping a short extension) without splitting a UTF-8 sequence. Returns fallback when nothing usable
// remains. Idempotent: sanitizing its own output returns it unchanged.
std::string SanitizePathComponent(std::string_view text, std::string_view fallback, size_t maxBytes = 128);
// Folder name of a course server: "https://user@Course.Example.edu:8443/api" -> "course.example.edu_8443"
std::string ServerFolderName(std::string_view serverUrl);
// replaces control characters (except \n and \t when multiline) and truncates
std::string SanitizeDisplayText(std::string_view text, size_t maxLen, bool multiline);

// ---------------------------------------------------------------- errors (spec §1)
enum class ErrorCode : uint8 {
    None,
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    RateLimited,
    PolicyExpired,
    PolicyNotStarted,
    AlreadySolved,
    ItemDisabled,
    UnsupportedClient,
    ServerError,
    Conflict,        // 409 of the note endpoints (compare-and-set failed, spec §10.11); SubmitFlag's 409 is AlreadySolved
    PayloadTooLarge, // 413 (spec §10.9), mapped from the HTTP status
    Transport, // client side: no HTTP response at all
    Protocol,  // client side: response does not follow the contract
};

struct ServerError {
    ErrorCode code{ ErrorCode::None };
    long httpStatus{ 0 };
    std::string details;
    bool retryable{ false };
    uint32 retryAfterSeconds{ 0 };
};

std::string_view ErrorCodeName(ErrorCode code) noexcept;
ServerError ParseErrorEnvelope(long httpStatus, BufferView body, std::string_view retryAfterHeader);
std::string DescribeError(const ServerError& err);

// JSON string literal of s (quotes included) appended to out: the hand-built request bodies (no copy of secrets in a json DOM)
void AppendJsonString(SecureString& out, std::string_view s);

// ---------------------------------------------------------------- audiences (course notes §10.11, solutions §10.12)
enum class NoteAudience : uint8 { All, G1, G2 };
std::string_view NoteAudienceName(NoteAudience a) noexcept; // "all", "G1", "G2"
// the wire names above; anything else (other case, unknown group) is not an audience
std::optional<NoteAudience> ParseNoteAudience(std::string_view name) noexcept;

// ---------------------------------------------------------------- connect (spec §2.1)
struct ConnectResponse {
    bool legacy{ false }; // empty / non-JSON 200 body from a pre-v2 server
    uint32 protocolVersion{ 0 };
    std::string serverVersion;
    uint64 serverTime{ 0 };
    std::vector<uint8> policyBytes;
    std::vector<uint8> signature;
    std::string displayName;
    int64 score{ 0 };
    // optional, additive (spec §10.12): course-staff tokens may publish solutions; the audiences they may publish to
    // (All first, unknown names dropped). GetWork is authoritative; absent = not announced at connect.
    std::optional<bool> canPublishSolutions;
    std::optional<std::vector<NoteAudience>> audiences;
};
Utils::GStatus ParseConnectResponse(BufferView body, ConnectResponse& out);

// ---------------------------------------------------------------- catalogue (spec §3)
enum class DeliveryMode : uint8 { File, Memory };
enum class ItemKind : uint8 { Problem, ResourceFile, ResourceText, ResourceLink };

struct MeState {
    bool solved{ false };
    uint32 attempts{ 0 };
    int64 pointsAwarded{ 0 };
    bool hasPointsAwarded{ false }; // the server sent pointsAwarded (older servers do not: the points of a solved problem are unknown)
    uint64 solvedAt{ 0 };           // 0 = not sent
    uint64 firstDeliveredAt{ 0 };
    // course work saved on the server (spec §10.12): when, and its revision; 0 = none
    uint64 workSavedAt{ 0 };
    int64 workRevision{ 0 };
};

struct CatalogueItem {
    ItemKind kind{ ItemKind::Problem };
    std::string name;
    std::string title;
    std::string description;
    int64 order{ 0 };
    DeliveryMode deliveryMode{ DeliveryMode::File };
    std::string fileName;
    std::string mimeType;
    std::string sha256;
    std::string url; // links only
    uint64 size{ 0 };
    int64 pointsMax{ 0 };
    int64 pointsCurrent{ 0 };
    int64 pointsMin{ 0 };
    bool requireExplanation{ false };
    // a teacher solution is published for this student (spec §10.12), and it carries a replay journal
    bool solutionAvailable{ false };
    bool solutionHasReplay{ false };
    bool hasMe{ false };
    MeState me;

    inline bool IsProblem() const noexcept
    {
        return kind == ItemKind::Problem;
    }
};

struct Week {
    int64 id{ 0 };
    std::string name;
    std::string title;
    std::string description;
    int64 order{ 0 };
    uint64 visibleFrom{ 0 };  // 0 = not set
    uint64 visibleUntil{ 0 }; // 0 = not set
    std::vector<CatalogueItem> problems;
    std::vector<CatalogueItem> resources;
};

struct Catalogue {
    bool legacy{ false };
    std::vector<Week> weeks;
    uint32 rejectedItems{ 0 }; // malformed / disabled entries that were dropped defensively

    const CatalogueItem* Find(std::string_view name, bool problem) const noexcept;
    const Week* FindWeekOf(std::string_view name) const noexcept;
};

Utils::GStatus ParseWeeks(BufferView body, Catalogue& out);
Utils::GStatus ParseLegacyProblems(BufferView body, Catalogue& out);

// ---------------------------------------------------------------- delivery (spec §3.3)
struct DeliveryHeaders {
    bool hasMode{ false };
    DeliveryMode mode{ DeliveryMode::File };
    bool encrypted{ false };
    std::string sha256; // lowercase hex of the plaintext, may be empty for legacy servers
    std::string fileName;
    uint32 itemVersion{ 0 };
};
Utils::GStatus ParseDeliveryHeaders(const HeaderMap& headers, bool requireV2, DeliveryHeaders& out);

// ---------------------------------------------------------------- submissions (spec §4)
// The work of the task sent with a flag when the policy asks for it (submission.attachWork): the canonical work document
// (LearningWork.hpp, PrepareSubmissionWork), or why nothing is attached. Never logged, never in telemetry.
constexpr std::string_view SUBMISSION_WORK_NO_WINDOW      = "no_window";      // the task is not open in a student window
constexpr std::string_view SUBMISSION_WORK_NO_DISASSEMBLY = "no_disassembly"; // that window has no disassembly view
constexpr std::string_view SUBMISSION_WORK_NOT_ANALYSED   = "not_analysed";   // no code zone analysed yet
constexpr std::string_view SUBMISSION_WORK_TOO_LARGE      = "too_large";      // above the cap even without the journal
constexpr std::string_view SUBMISSION_WORK_INVALID        = "invalid";        // the document failed the validation
bool IsSubmissionWorkOmittedReason(std::string_view reason) noexcept;

struct SubmissionWork {
    std::string document;      // canonical compact work document (meta.kind "submission"); empty when omitted
    bool hasReplay{ false };   // client-declared metadata, as SaveWork
    uint32 replaySteps{ 0 };   // 0 without a replay
    std::string replayOmitted; // "too_large": the journal was left out to fit the cap (the annotations are sent)
    std::string omitted;       // nothing attached: one of the SUBMISSION_WORK_* reasons

    bool Attached() const noexcept
    {
        return omitted.empty() && !document.empty();
    }
    static SubmissionWork Omitted(std::string_view reason)
    {
        SubmissionWork w;
        w.omitted = std::string(reason);
        return w;
    }
};

struct SubmitRequest {
    std::string problem;
    SecureString flag;
    SecureString explanation;
    std::string clientSubmissionId;
    std::string policyId;
    std::string policyDigest;
    std::string clientVersion;
    uint64 clientTime{ 0 };
    // policy submission.attachWork: "work" (an attached document) or "workOmitted" follows clientTime; false: the legacy body
    bool attachWork{ false };
    SubmissionWork work;
};
// the document of an attached work is embedded as is (a JSON object): it must be canonical (ValidateWorkDocumentText)
SecureString BuildSubmitBody(const SubmitRequest& req);
// the same body with `work` in place of req.work (the submission sent again without its document)
SecureString BuildSubmitBody(const SubmitRequest& req, const SubmissionWork& work);

struct SubmitResult {
    bool correct{ false };
    int64 points{ 0 };
    uint32 attempts{ 0 };
    bool alreadySolved{ false };
    bool duplicate{ false };
    bool hasTotalScore{ false };
    int64 totalScore{ 0 };
    bool legacy{ false };
    std::string details;
    // the server stored the attached work with the submission (absent: a server that does not report it)
    std::optional<bool> workStored;
};
// handles 200 (v2 and legacy bodies) and 409 ALREADY_SOLVED; other statuses are errors
Utils::GStatus ParseSubmitResponse(long httpStatus, BufferView body, SubmitResult& out, ServerError& err);

// ---------------------------------------------------------------- score details (optional POST /GView/GetScore)
// Every problem the student solved or attempted (also of weeks no longer visible) and the manual adjustments; the
// server keeps total == sum(items.pointsAwarded) + sum(adjustments.points). Entries beyond the caps, malformed entries
// and repeated problems are dropped (counted in rejectedEntries); unknown fields are ignored.
constexpr size_t MAX_SCORE_ITEMS              = 2000;
constexpr size_t MAX_SCORE_ADJUSTMENTS        = 500;
constexpr size_t MAX_ADJUSTMENT_REASON_LENGTH = 256;
// every point value is clamped to +/- this (items: 0..this), so no sum of a capped report can overflow
constexpr int64 MAX_SCORE_POINTS = 1000000000;
// the total is clamped to +/- this
constexpr int64 MAX_SCORE_TOTAL = 1000000000000000;

struct ScoreItem {
    std::string problem;   // a valid item name
    std::string title;     // the problem name when the server sent none
    std::string week;      // the server's identifier of the week (a string, or an integer as text); may be empty
    std::string weekTitle; // may be empty
    int64 pointsMax{ 0 };
    int64 pointsMin{ 0 };
    int64 pointsAwarded{ 0 };
    bool solved{ false };
    uint32 attempts{ 0 };
    uint64 solvedAt{ 0 }; // 0 = not sent
};

struct ScoreAdjustment {
    std::string reason; // plain text, "Adjustment" when the server sent none
    int64 points{ 0 };  // may be negative
    uint64 at{ 0 };     // 0 = not sent
};

struct ScoreReport {
    int64 total{ 0 };
    std::vector<ScoreItem> items;
    std::vector<ScoreAdjustment> adjustments;
    uint32 rejectedEntries{ 0 };
};
// a 2xx body; "total" (an integer) and "items" (an array) are required, "adjustments" is optional
Utils::GStatus ParseScoreResponse(BufferView body, ScoreReport& out);
} // namespace GView::Security::Learning
