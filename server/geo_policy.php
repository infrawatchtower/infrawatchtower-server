<?php
declare(strict_types=1);

const GEO_COUNTRY_CODES = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW';

function geo_country_codes(): array
{
    return explode(' ', GEO_COUNTRY_CODES);
}

function geo_is_known_country_code(string $country): bool
{
    return in_array($country, geo_country_codes(), true);
}

function geo_is_valid_country_list(mixed $countries): bool
{
    if (!is_array($countries) || !array_is_list($countries) || count($countries) > 249) {
        return false;
    }
    foreach ($countries as $country) {
        if (!is_string($country) || !geo_is_known_country_code($country)) {
            return false;
        }
    }
    return count(array_unique($countries)) === count($countries);
}
