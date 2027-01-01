#Thanks to SANS Instructor Don Williams for writing this https://www.sans.org/instructors/donald-williams
#Don based this off of Dustin Lee's Security Onion integration Script here: https://github.com/dlee35/domain_stats2_so/blob/master/domainstats.bro

module DomainStats;

#Uncomment the next line if running in a VM or other system where packets normally have bad checksums.
redef ignore_checksums = T;

export {
    # This redef is purely for testing pcap and not designed for active networks
    # Set to F or comment before adding to production
    # redef exit_only_after_terminate = T;

    global domainstats_url = "http://localhost:5730/"; # add desired DS url here
    global ignore_domains = set(".rdap.net"); # add domains to exclude here
    global queried_domains: table[string] of count &default=0 &create_expire=1days; # keep state of domains to prevent duplicate queries
    global domain_suffixes = /MATCH_NOTHING/; # idea borrowed from: https://github.com/theflakes/bro-large_uploads
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time             &log;
        uid: string          &log;
        query: string        &log;
        alerts: vector of string  &log &optional;
        category: string     &log;
        freq_avg_prob: string &log;
        freq_word_prob: string &log;
        seen_by_web: string  &log;
        seen_by_isc: string   &log;
        seen_by_you: string  &log;
        risk_score: double   &log &optional;
        risk_reasons: vector of string  &log &optional;
    };

    # Shape of the domain_stats JSON response, used to parse it with from_json()
    type Response: record {
        alerts: vector of string;
        category: string;
        freq_score: vector of double &optional;
        risk_reasons: vector of string &optional;
        risk_score: double &optional;
        seen_by_isc: string;
        seen_by_web: string;
        seen_by_you: string;
    };

    redef record connection += {
        domainstats : Info &optional;
    };
}

event zeek_init() &priority=5
{
    domain_suffixes = set_to_regex(ignore_domains, "(~~)$");
    Log::create_stream(DomainStats::LOG, [$columns=Info, $path="domainstats"]);
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
{
        if (c$id$resp_p == 53/udp || c$id$resp_p == 53/tcp) {
        local dsurl = domainstats_url;
        local domain = fmt("%s",c$dns$query);
        if (domain in queried_domains || domain_suffixes in domain) {
            return;
        }
        else {
            local request: ActiveHTTP::Request = [
                $url = dsurl + domain
            ];
            queried_domains[domain] = 1;
            when (local res = ActiveHTTP::request(request)) {
                print res?$body;
                if (|res| > 0) {
                    if (res?$body) {
                        # freq_score is the string "ERROR" instead of a list when a name has no valid eTLD
                        local body = gsub(res$body, /\"freq_score\": ?\"[^\"]*\"/, "\"freq_score\":null");
                        local parsed = from_json(body, DomainStats::Response);
                        if (parsed$valid) {
                            local data = parsed$v as DomainStats::Response;
                            local freq_avg_prob = "";
                            local freq_word_prob = "";
                            if (data?$freq_score && |data$freq_score| == 2) {
                                freq_avg_prob = fmt("%.4f", data$freq_score[0]);
                                freq_word_prob = fmt("%.4f", data$freq_score[1]);
                            }
                            local rec: DomainStats::Info = [$ts=c$start_time, $uid=c$uid, $query=domain, $seen_by_web=data$seen_by_web, $seen_by_isc=data$seen_by_isc, $seen_by_you=data$seen_by_you, $category=data$category, $alerts=data$alerts, $freq_avg_prob=freq_avg_prob, $freq_word_prob=freq_word_prob];
                            if (data?$risk_score)
                                rec$risk_score = data$risk_score;
                            if (data?$risk_reasons)
                                rec$risk_reasons = data$risk_reasons;
                            Log::write(DomainStats::LOG, rec);
                        }
                        else {
                            Reporter::warning(fmt("domain_stats: could not parse the response for %s", domain));
                        }
                    }
                }
            }
        }
    }
}