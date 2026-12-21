from stix2.patterns import StringConstant
from .nvd import fetch_nvd_api


def fetch_url(url, config, callback, ratelimit_window=30):
    # Finish pagination before expensive per-CVE enrichment can shift the result set.
    all_responses_content = list(fetch_nvd_api(
        url, query=dict(resultsPerPage=config.results_per_page), api_key=config.nvd_api_key
    ))
    if callable(callback):
        for data in all_responses_content:
            callback(data, config)
    return all_responses_content

def make_stix_pattern_string(cpe_string):
    return str(StringConstant(cpe_string))
