#include "netsage/core/json.hpp"

#include <cctype>
#include <iomanip>
#include <sstream>

namespace netsage {
namespace {

class Parser {
public:
    explicit Parser(const std::string& text) : text_(text) {}

    Json parse() {
        skipWhitespace();
        Json value = parseValue();
        skipWhitespace();
        if (pos_ != text_.size()) {
            throw JsonParseError("Unexpected trailing JSON content");
        }
        return value;
    }

private:
    Json parseValue() {
        skipWhitespace();
        if (pos_ >= text_.size()) {
            throw JsonParseError("Unexpected end of JSON");
        }
        const char c = text_[pos_];
        if (c == '"') return Json(parseString());
        if (c == '{') return parseObject();
        if (c == '[') return parseArray();
        if (c == 't') return parseLiteral("true", Json(true));
        if (c == 'f') return parseLiteral("false", Json(false));
        if (c == 'n') return parseLiteral("null", Json(nullptr));
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return Json(parseNumber());
        throw JsonParseError("Unexpected JSON token");
    }

    Json parseLiteral(const std::string& literal, Json value) {
        if (text_.compare(pos_, literal.size(), literal) != 0) {
            throw JsonParseError("Invalid JSON literal");
        }
        pos_ += literal.size();
        return value;
    }

    Json parseObject() {
        Json::Object object;
        expect('{');
        skipWhitespace();
        if (peek('}')) {
            ++pos_;
            return object;
        }
        while (true) {
            skipWhitespace();
            std::string key = parseString();
            skipWhitespace();
            expect(':');
            object[key] = parseValue();
            skipWhitespace();
            if (peek('}')) {
                ++pos_;
                break;
            }
            expect(',');
        }
        return object;
    }

    Json parseArray() {
        Json::Array array;
        expect('[');
        skipWhitespace();
        if (peek(']')) {
            ++pos_;
            return array;
        }
        while (true) {
            array.push_back(parseValue());
            skipWhitespace();
            if (peek(']')) {
                ++pos_;
                break;
            }
            expect(',');
        }
        return array;
    }

    std::string parseString() {
        expect('"');
        std::string out;
        while (pos_ < text_.size()) {
            char c = text_[pos_++];
            if (c == '"') return out;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) throw JsonParseError("Invalid string escape");
            char esc = text_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: throw JsonParseError("Unsupported JSON escape");
            }
        }
        throw JsonParseError("Unterminated JSON string");
    }

    double parseNumber() {
        const std::size_t start = pos_;
        if (peek('-')) ++pos_;
        while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        if (peek('.')) {
            ++pos_;
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        }
        if (peek('e') || peek('E')) {
            ++pos_;
            if (peek('+') || peek('-')) ++pos_;
            while (pos_ < text_.size() && std::isdigit(static_cast<unsigned char>(text_[pos_]))) ++pos_;
        }
        return std::stod(text_.substr(start, pos_ - start));
    }

    void skipWhitespace() {
        while (pos_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[pos_]))) ++pos_;
    }

    bool peek(char c) const {
        return pos_ < text_.size() && text_[pos_] == c;
    }

    void expect(char c) {
        if (!peek(c)) throw JsonParseError("Expected JSON delimiter");
        ++pos_;
    }

    const std::string& text_;
    std::size_t pos_{0};
};

std::string escape(const std::string& value) {
    std::ostringstream out;
    for (char c : value) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default: out << c; break;
        }
    }
    return out.str();
}

void dumpJson(const Json& json, std::ostringstream& out, int indent, int depth) {
    if (json.isNull()) {
        out << "null";
    } else if (json.isBool()) {
        out << (json.asBool() ? "true" : "false");
    } else if (json.isNumber()) {
        out << std::setprecision(15) << json.asNumber();
    } else if (json.isString()) {
        out << '"' << escape(json.asString()) << '"';
    } else if (json.isArray()) {
        out << '[';
        const auto& arr = json.asArray();
        for (std::size_t i = 0; i < arr.size(); ++i) {
            if (i) out << ',';
            if (indent >= 0) out << '\n' << std::string((depth + 1) * indent, ' ');
            dumpJson(arr[i], out, indent, depth + 1);
        }
        if (!arr.empty() && indent >= 0) out << '\n' << std::string(depth * indent, ' ');
        out << ']';
    } else {
        out << '{';
        const auto& obj = json.asObject();
        std::size_t index = 0;
        for (const auto& kv : obj) {
            if (index++) out << ',';
            if (indent >= 0) out << '\n' << std::string((depth + 1) * indent, ' ');
            out << '"' << escape(kv.first) << "\":";
            if (indent >= 0) out << ' ';
            dumpJson(kv.second, out, indent, depth + 1);
        }
        if (!obj.empty() && indent >= 0) out << '\n' << std::string(depth * indent, ' ');
        out << '}';
    }
}

} // namespace

Json::Json() : value_(nullptr) {}
Json::Json(std::nullptr_t) : value_(nullptr) {}
Json::Json(bool value) : value_(value) {}
Json::Json(int value) : value_(static_cast<double>(value)) {}
Json::Json(double value) : value_(value) {}
Json::Json(const char* value) : value_(std::string(value)) {}
Json::Json(std::string value) : value_(std::move(value)) {}
Json::Json(Array value) : value_(std::move(value)) {}
Json::Json(Object value) : value_(std::move(value)) {}

Json Json::parse(const std::string& text) { return Parser(text).parse(); }

bool Json::isNull() const { return std::holds_alternative<std::nullptr_t>(value_); }
bool Json::isBool() const { return std::holds_alternative<bool>(value_); }
bool Json::isNumber() const { return std::holds_alternative<double>(value_); }
bool Json::isString() const { return std::holds_alternative<std::string>(value_); }
bool Json::isArray() const { return std::holds_alternative<Array>(value_); }
bool Json::isObject() const { return std::holds_alternative<Object>(value_); }

bool Json::asBool(bool fallback) const { return isBool() ? std::get<bool>(value_) : fallback; }
double Json::asNumber(double fallback) const { return isNumber() ? std::get<double>(value_) : fallback; }
std::string Json::asString(const std::string& fallback) const { return isString() ? std::get<std::string>(value_) : fallback; }
const Json::Array& Json::asArray() const { return std::get<Array>(value_); }
const Json::Object& Json::asObject() const { return std::get<Object>(value_); }

bool Json::contains(const std::string& key) const {
    return isObject() && asObject().find(key) != asObject().end();
}

const Json& Json::at(const std::string& key) const {
    static const Json nullValue;
    if (!isObject()) return nullValue;
    const auto it = asObject().find(key);
    return it == asObject().end() ? nullValue : it->second;
}

const Json& Json::operator[](const std::string& key) const { return at(key); }

std::string Json::dump(int indent) const {
    std::ostringstream out;
    dumpJson(*this, out, indent, 0);
    return out.str();
}

} // namespace netsage
