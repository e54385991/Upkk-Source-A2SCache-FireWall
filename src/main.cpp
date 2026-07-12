#include "bpf_manager.hpp"
#include "cidr.hpp"
#include "config.hpp"
#include "geoip_database.hpp"
#include "query_prober.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef FILTER_DEFAULT_CONFIG
#define FILTER_DEFAULT_CONFIG "/etc/linux-filter/config.json"
#endif

#ifndef FILTER_DEFAULT_BPF_OBJECT
#define FILTER_DEFAULT_BPF_OBJECT "/usr/lib/linux-filter/filter_xdp.bpf.o"
#endif

#ifndef FILTER_DEFAULT_WEB_DIR
#define FILTER_DEFAULT_WEB_DIR "/usr/share/linux-filter/web"
#endif

namespace linux_filter {
namespace {

struct Options {
    std::filesystem::path config_path{FILTER_DEFAULT_CONFIG};
    std::filesystem::path bpf_object_path{FILTER_DEFAULT_BPF_OBJECT};
    std::filesystem::path web_directory{FILTER_DEFAULT_WEB_DIR};
    std::string listen_address{"127.0.0.1"};
    std::string api_token;
    int port{8787};
    bool check_config{false};
    bool detach{false};
};

void print_usage(const char *program)
{
    std::cout
        << "用法: " << program << " [选项]\n"
        << "  --config PATH       配置文件路径\n"
        << "  --bpf-object PATH   XDP BPF 对象文件路径\n"
        << "  --web-dir PATH      Web 静态文件目录\n"
        << "  --listen ADDRESS    Web 监听地址，默认 127.0.0.1\n"
        << "  --port PORT         Web 端口，默认 8787\n"
        << "  --api-token TOKEN   API Bearer Token；也可用 LINUX_FILTER_API_TOKEN\n"
        << "  --check-config      只验证配置后退出\n"
        << "  --detach            安全清理本网卡遗留的 filter_xdp 程序\n"
        << "  --help              显示帮助\n";
}

Options parse_options(int argc, char **argv)
{
    Options options;
    if (const char *token = std::getenv("LINUX_FILTER_API_TOKEN"))
        options.api_token = token;

    auto require_value = [&](int &index, const std::string &name) -> std::string {
        if (index + 1 >= argc)
            throw std::invalid_argument(name + " 缺少参数");
        return argv[++index];
    };

    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "--config")
            options.config_path = require_value(index, argument);
        else if (argument == "--bpf-object")
            options.bpf_object_path = require_value(index, argument);
        else if (argument == "--web-dir")
            options.web_directory = require_value(index, argument);
        else if (argument == "--listen")
            options.listen_address = require_value(index, argument);
        else if (argument == "--port")
            options.port = std::stoi(require_value(index, argument));
        else if (argument == "--api-token")
            options.api_token = require_value(index, argument);
        else if (argument == "--check-config")
            options.check_config = true;
        else if (argument == "--detach")
            options.detach = true;
        else if (argument == "--help" || argument == "-h") {
            print_usage(argv[0]);
            std::exit(0);
        } else {
            throw std::invalid_argument("未知参数: " + argument);
        }
    }

    if (options.port < 1 || options.port > 65535)
        throw std::invalid_argument("Web 端口必须在 1-65535 之间");
    if (options.listen_address != "127.0.0.1" && options.listen_address != "::1" &&
        options.api_token.empty())
        throw std::invalid_argument("监听非本机地址时必须设置 --api-token 或 LINUX_FILTER_API_TOKEN");

    return options;
}

void send_json(httplib::Response &response, const nlohmann::json &json, int status = 200)
{
    response.status = status;
    response.set_content(json.dump(), "application/json; charset=utf-8");
}

void send_error(httplib::Response &response, int status, const std::string &message)
{
    send_json(response, {{"error", message}}, status);
}

class Application {
public:
    Application(AppConfig config, std::filesystem::path config_path,
                std::filesystem::path bpf_object_path)
        : config_(std::move(config)),
          config_path_(std::move(config_path)),
          bpf_(std::move(bpf_object_path)),
          prober_(
              [this](const QueryCacheEndpoint &endpoint, a2s::QueryType type,
                     const std::vector<std::uint8_t> &payload,
                     std::uint64_t expiry, std::uint32_t generation,
                     std::string &error) {
                  std::lock_guard lock(mutex_);
                  return bpf_.write_query_cache(endpoint, type, payload, expiry,
                                                generation, error);
              },
              [this](const QueryCacheEndpoint &endpoint, a2s::QueryType type,
                     std::string &error) {
                  std::lock_guard lock(mutex_);
                  return bpf_.erase_query_cache(endpoint, type, error);
              }),
          started_at_(std::chrono::steady_clock::now())
    {
    }

    void apply_initial()
    {
        std::lock_guard lock(mutex_);
        std::string error;
        if (!bpf_.apply(config_, error) && !error.empty())
            std::cerr << "警告: " << error << '\n';
        prober_.configure(config_);
    }

    nlohmann::json get_config()
    {
        std::lock_guard lock(mutex_);
        return {
            {"config", config_to_json(config_)},
            {"runtime", bpf_.status_json()},
        };
    }

    nlohmann::json update_config(const nlohmann::json &request)
    {
        std::lock_guard lock(mutex_);
        AppConfig next = config_from_json(request, config_);
        next.generation = config_.generation == std::numeric_limits<std::uint32_t>::max()
            ? 1U : config_.generation + 1U;
        save_config(config_path_, next);

        std::string apply_error;
        const bool applied = bpf_.apply(next, apply_error);
        config_ = std::move(next);
        prober_.configure(config_);

        nlohmann::json response = {
            {"config", config_to_json(config_)},
            {"applied", applied},
            {"runtime", bpf_.status_json()},
        };
        if (!apply_error.empty())
            response["warning"] = apply_error;
        return response;
    }

    nlohmann::json get_list(const std::string &kind)
    {
        std::lock_guard lock(mutex_);
        const auto &items = list_for_kind(kind);
        return {{"kind", kind}, {"items", items}};
    }

    nlohmann::json add_list_entry(const std::string &kind, const std::string &cidr)
    {
        std::lock_guard lock(mutex_);
        std::string parse_error;
        auto parsed = parse_ipv4_cidr(cidr, parse_error);
        if (!parsed)
            throw std::invalid_argument(parse_error);

        auto &items = list_for_kind(kind);
        if (std::find(items.begin(), items.end(), parsed->canonical) == items.end()) {
            items.push_back(parsed->canonical);
            std::sort(items.begin(), items.end());
            persist_and_apply();
        }
        return {{"kind", kind}, {"items", items}};
    }

    nlohmann::json delete_list_entry(const std::string &kind, const std::string &cidr)
    {
        std::lock_guard lock(mutex_);
        std::string parse_error;
        auto parsed = parse_ipv4_cidr(cidr, parse_error);
        if (!parsed)
            throw std::invalid_argument(parse_error);

        auto &items = list_for_kind(kind);
        const auto old_size = items.size();
        items.erase(std::remove(items.begin(), items.end(), parsed->canonical), items.end());
        if (items.size() != old_size)
            persist_and_apply();
        return {{"kind", kind}, {"items", items}};
    }

    nlohmann::json stats()
    {
        std::lock_guard lock(mutex_);
        const auto uptime = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - started_at_).count();
        return {{"stats", bpf_.stats_json(static_cast<std::uint64_t>(uptime), config_)}};
    }

    nlohmann::json cache_status()
    {
        std::lock_guard lock(mutex_);
        return {{"cache", prober_.status_json()}};
    }

    nlohmann::json refresh_cache()
    {
        std::lock_guard lock(mutex_);
        if (!config_.enabled || !config_.query_cache.enabled ||
            !config_.query_cache.active_probe_enabled)
            throw std::invalid_argument("过滤引擎、查询缓存和主动查询后端必须同时启用");
        prober_.refresh();
        return {{"accepted", true}, {"cache", prober_.status_json()}};
    }

    nlohmann::json clear_cache()
    {
        std::lock_guard lock(mutex_);
        std::string error;
        if (!bpf_.clear_query_cache(error))
            throw std::runtime_error(error);
        prober_.reset_status();
        return {{"cleared", true}};
    }

    nlohmann::json geoip_status()
    {
        std::lock_guard lock(mutex_);
        GeoIpDatabaseInfo info;
        std::string error;
        const bool valid = inspect_geoip_database(config_.geoip.database_file, info, error);
        const auto runtime = bpf_.status_json();
        return {{"geoip", {
            {"enabled", config_.geoip.enabled},
            {"mode", config_.geoip.mode},
            {"database_file", config_.geoip.database_file.string()},
            {"exists", std::filesystem::is_regular_file(config_.geoip.database_file)},
            {"valid", valid},
            {"database_type", info.database_type},
            {"ip_version", info.ip_version},
            {"build_epoch", info.build_epoch},
            {"file_size", info.file_size},
            {"runtime_prefixes", runtime.value("geoip_prefixes", 0)},
            {"source_url", kGeoIpLatestUrl},
            {"error", valid ? "" : error},
        }}};
    }

    nlohmann::json download_geoip()
    {
        std::lock_guard download_lock(geoip_download_mutex_);
        std::filesystem::path destination;
        {
            std::lock_guard lock(mutex_);
            destination = config_.geoip.database_file;
        }
        const auto managed_directory = std::filesystem::path("/var/lib/linux-filter/geoip2");
        const auto normalized = std::filesystem::absolute(destination).lexically_normal();
        const auto relative = normalized.lexically_relative(managed_directory);
        if (relative.empty() || relative.native().starts_with(".."))
            throw std::invalid_argument(
                "在线下载仅允许写入 /var/lib/linux-filter/geoip2；自定义路径请手动放置 MMDB");
        destination = normalized;
        GeoIpDatabaseInfo info;
        std::string error;
        if (!download_latest_geoip_database(destination, info, error))
            throw std::runtime_error(error);

        bool applied = true;
        std::string apply_error;
        {
            std::lock_guard lock(mutex_);
            if (config_.geoip.enabled && config_.geoip.database_file == destination)
                applied = bpf_.apply(config_, apply_error);
        }
        nlohmann::json result = {{"downloaded", true}, {"applied", applied},
            {"geoip", {{"database_file", destination.string()},
                        {"database_type", info.database_type},
                        {"ip_version", info.ip_version},
                        {"build_epoch", info.build_epoch},
                        {"file_size", info.file_size},
                        {"source_url", kGeoIpLatestUrl}}}};
        if (!apply_error.empty()) result["warning"] = apply_error;
        return result;
    }

    nlohmann::json capture_events(std::uint64_t after, std::size_t limit)
    {
        std::lock_guard lock(mutex_);
        return {{"capture", bpf_.capture_events_json(after, limit)}};
    }

    nlohmann::json clear_capture_events()
    {
        std::lock_guard lock(mutex_);
        bpf_.clear_capture_events();
        return {{"cleared", true}};
    }

    nlohmann::json qconnect_allowlist()
    {
        std::lock_guard lock(mutex_);
        return {{"temporary_whitelist", bpf_.qconnect_allowlist_json()}};
    }

    nlohmann::json revoke_qconnect_access(const std::string &ip)
    {
        std::lock_guard lock(mutex_);
        std::string error;
        if (!bpf_.revoke_qconnect_access(ip, error))
            throw std::invalid_argument(error);
        return {{"revoked", ip}};
    }

    nlohmann::json clear_qconnect_access()
    {
        std::lock_guard lock(mutex_);
        std::string error;
        if (!bpf_.clear_qconnect_access(error))
            throw std::runtime_error(error);
        return {{"cleared", true}};
    }

    nlohmann::json temporary_bans()
    {
        std::lock_guard lock(mutex_);
        return {{"temporary_blacklist", bpf_.bans_json()}};
    }

    nlohmann::json clear_temporary_bans(const std::string &ip)
    {
        std::lock_guard lock(mutex_);
        std::string error;
        if (!bpf_.clear_bans(ip, error))
            throw std::invalid_argument(error);
        return ip.empty() ? nlohmann::json{{"cleared", true}} :
                            nlohmann::json{{"cleared_ip", ip}};
    }

private:
    std::vector<std::string> &list_for_kind(const std::string &kind)
    {
        if (kind == "whitelist")
            return config_.whitelist;
        if (kind == "blacklist")
            return config_.blacklist;
        throw std::invalid_argument("kind 必须为 whitelist 或 blacklist");
    }

    void persist_and_apply()
    {
        config_.generation = config_.generation == std::numeric_limits<std::uint32_t>::max()
            ? 1U : config_.generation + 1U;
        save_config(config_path_, config_);
        std::string error;
        if (!bpf_.apply(config_, error) && !error.empty())
            std::cerr << "警告: 名单已保存，但应用到 XDP 失败: " << error << '\n';
        prober_.configure(config_);
    }

    std::mutex mutex_;
    std::mutex geoip_download_mutex_;
    AppConfig config_;
    std::filesystem::path config_path_;
    BpfManager bpf_;
    QueryProber prober_;
    std::chrono::steady_clock::time_point started_at_;
};

bool authorized(const httplib::Request &request, httplib::Response &response,
                const std::string &token)
{
    if (token.empty())
        return true;

    const std::string expected = "Bearer " + token;
    const std::string authorization = request.get_header_value("Authorization");
    const std::string alternate = request.get_header_value("X-API-Token");
    if (authorization == expected || alternate == token)
        return true;

    response.set_header("WWW-Authenticate", "Bearer realm=\"Linux Filter\"");
    send_error(response, 401, "需要有效的 API Token");
    return false;
}

std::string request_kind(const httplib::Request &request)
{
    if (!request.has_param("kind"))
        throw std::invalid_argument("缺少 kind 参数");
    return request.get_param_value("kind");
}

} // namespace
} // namespace linux_filter

int main(int argc, char **argv)
{
    using namespace linux_filter;

    try {
        const Options options = parse_options(argc, argv);
        AppConfig config = load_config(options.config_path);

        if (options.check_config) {
            std::cout << config_to_json(config, true).dump(2) << '\n';
            return 0;
        }

        if (options.detach) {
            std::string error;
            std::vector<std::string> interfaces{config.interface_name};
            if (config.port_forwarding.enabled)
                interfaces.insert(interfaces.end(), config.port_forwarding.interfaces.begin(),
                                  config.port_forwarding.interfaces.end());
            for (const auto &name : interfaces) {
                if (!BpfManager::detach_stale(name, error)) {
                    std::cerr << "清理失败: " << error << '\n';
                    return 1;
                }
                std::cout << "已检查并清理 " << name << " 上的遗留 filter_xdp 程序\n";
            }
            return 0;
        }

        Application application(std::move(config), options.config_path, options.bpf_object_path);
        application.apply_initial();

        httplib::Server server;
        server.set_payload_max_length(4U * 1024U * 1024U);
        server.set_read_timeout(10, 0);
        server.set_write_timeout(10, 0);
        server.set_default_headers({
            {"Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"},
            {"Permissions-Policy", "camera=(), microphone=(), geolocation=()"},
            {"X-Content-Type-Options", "nosniff"},
            {"X-Frame-Options", "DENY"},
            {"Referrer-Policy", "no-referrer"},
        });
        server.set_post_routing_handler([](const httplib::Request &, httplib::Response &response) {
            /* cpp-httplib's static-file handler may add its own cache metadata.
             * Overwrite it after routing so HTML, JS and CSS are never reused
             * across deployments by a browser or reverse proxy. */
            response.set_header("Cache-Control",
                                "no-store, no-cache, must-revalidate, max-age=0");
            response.set_header("Pragma", "no-cache");
            response.set_header("Expires", "0");
        });

        server.Get("/api/health", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, {{"ok", true}});
        });

        server.Get("/api/config", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.get_config());
        });

        server.Put("/api/config", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.update_config(nlohmann::json::parse(request.body)));
            } catch (const nlohmann::json::exception &error) {
                send_error(response, 400, std::string("JSON 格式错误: ") + error.what());
            } catch (const std::invalid_argument &error) {
                send_error(response, 422, error.what());
            } catch (const std::exception &error) {
                send_error(response, 500, error.what());
            }
        });

        server.Get("/api/stats", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.stats());
        });

        server.Get("/api/cache/status", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.cache_status());
        });

        server.Post("/api/cache/refresh", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.refresh_cache(), 202);
            } catch (const std::invalid_argument &error) {
                send_error(response, 409, error.what());
            }
        });

        server.Delete("/api/cache", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.clear_cache());
            } catch (const std::exception &error) {
                send_error(response, 500, error.what());
            }
        });

        server.Get("/api/geoip/status", [&](const httplib::Request &request,
                                               httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.geoip_status());
        });

        server.Post("/api/geoip/download", [&](const httplib::Request &request,
                                                  httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.download_geoip());
            } catch (const std::invalid_argument &error) {
                send_error(response, 422, error.what());
            } catch (const std::exception &error) {
                send_error(response, 502, error.what());
            }
        });

        server.Get("/api/capture/events", [&](const httplib::Request &request,
                                                httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                const auto after = request.has_param("after")
                    ? std::stoull(request.get_param_value("after")) : 0ULL;
                const auto limit = request.has_param("limit")
                    ? static_cast<std::size_t>(std::stoul(request.get_param_value("limit"))) : 200U;
                send_json(response, application.capture_events(after, limit));
            } catch (const std::exception &error) {
                send_error(response, 400, std::string("抓包查询参数无效: ") + error.what());
            }
        });

        server.Delete("/api/capture/events", [&](const httplib::Request &request,
                                                   httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.clear_capture_events());
        });

        server.Get("/api/qconnect/allowlist", [&](const httplib::Request &request,
                                                    httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.qconnect_allowlist());
        });

        server.Delete("/api/qconnect/allowlist", [&](const httplib::Request &request,
                                                       httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                if (request.has_param("ip"))
                    send_json(response, application.revoke_qconnect_access(request.get_param_value("ip")));
                else
                    send_json(response, application.clear_qconnect_access());
            } catch (const std::invalid_argument &error) {
                send_error(response, 400, error.what());
            } catch (const std::exception &error) {
                send_error(response, 500, error.what());
            }
        });

        server.Get("/api/bans", [&](const httplib::Request &request,
                                      httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            send_json(response, application.temporary_bans());
        });

        server.Delete("/api/bans", [&](const httplib::Request &request,
                                         httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.clear_temporary_bans(
                    request.has_param("ip") ? request.get_param_value("ip") : ""));
            } catch (const std::invalid_argument &error) {
                send_error(response, 400, error.what());
            }
        });

        server.Get("/api/lists", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                send_json(response, application.get_list(request_kind(request)));
            } catch (const std::invalid_argument &error) {
                send_error(response, 400, error.what());
            }
        });

        server.Post("/api/lists", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                const auto json = nlohmann::json::parse(request.body);
                send_json(response, application.add_list_entry(
                    json.at("kind").get<std::string>(), json.at("cidr").get<std::string>()), 201);
            } catch (const nlohmann::json::exception &error) {
                send_error(response, 400, std::string("JSON 格式错误: ") + error.what());
            } catch (const std::invalid_argument &error) {
                send_error(response, 422, error.what());
            } catch (const std::exception &error) {
                send_error(response, 500, error.what());
            }
        });

        server.Delete("/api/lists", [&](const httplib::Request &request, httplib::Response &response) {
            if (!authorized(request, response, options.api_token))
                return;
            try {
                if (!request.has_param("cidr"))
                    throw std::invalid_argument("缺少 cidr 参数");
                send_json(response, application.delete_list_entry(
                    request_kind(request), request.get_param_value("cidr")));
            } catch (const std::invalid_argument &error) {
                send_error(response, 400, error.what());
            } catch (const std::exception &error) {
                send_error(response, 500, error.what());
            }
        });

        if (!std::filesystem::is_directory(options.web_directory) ||
            !server.set_mount_point("/", options.web_directory.string())) {
            std::cerr << "警告: 无法挂载 Web 静态目录 " << options.web_directory << '\n';
        }

        if (!server.bind_to_port(options.listen_address, options.port)) {
            std::cerr << "无法监听 " << options.listen_address << ':' << options.port << '\n';
            return 1;
        }

        sigset_t signals;
        sigemptyset(&signals);
        sigaddset(&signals, SIGINT);
        sigaddset(&signals, SIGTERM);
        pthread_sigmask(SIG_BLOCK, &signals, nullptr);

        std::thread server_thread([&] { server.listen_after_bind(); });
        std::cout << "Linux Filter Web UI: http://" << options.listen_address << ':' << options.port << '\n';

        int signal = 0;
        sigwait(&signals, &signal);
        server.stop();
        server_thread.join();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "启动失败: " << error.what() << '\n';
        return 1;
    }
}
