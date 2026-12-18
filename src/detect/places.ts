// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Places for the LOCATION type: countries, first-level regions of large countries, and world cities over about
// half a million people plus well-known smaller ones. Lower case, one entry per name; multi-word names use spaces.
export const COUNTRIES = "afghanistan albania algeria andorra angola argentina armenia australia austria azerbaijan bahamas bahrain bangladesh barbados belarus belgium belize benin bhutan bolivia bosnia botswana brazil brunei bulgaria burkina faso burundi cambodia cameroon canada chad chile china colombia comoros congo costa rica croatia cuba cyprus czechia czech republic denmark djibouti dominica dominican republic ecuador egypt el salvador eritrea estonia eswatini ethiopia fiji finland france gabon gambia georgia germany ghana greece grenada guatemala guinea guyana haiti honduras hungary iceland india indonesia iran iraq ireland israel italy jamaica japan jordan kazakhstan kenya kiribati kosovo kuwait kyrgyzstan laos latvia lebanon lesotho liberia libya liechtenstein lithuania luxembourg madagascar malawi malaysia maldives mali malta mauritania mauritius mexico moldova monaco mongolia montenegro morocco mozambique myanmar namibia nauru nepal netherlands new zealand nicaragua niger nigeria north korea north macedonia norway oman pakistan palau palestine panama papua new guinea paraguay peru philippines poland portugal qatar romania russia rwanda samoa san marino saudi arabia senegal serbia seychelles sierra leone singapore slovakia slovenia somalia south africa south korea south sudan spain sri lanka sudan suriname sweden switzerland syria taiwan tajikistan tanzania thailand togo tonga trinidad and tobago tunisia turkey türkiye turkmenistan tuvalu uganda ukraine united arab emirates united kingdom united states uruguay uzbekistan vanuatu vatican venezuela vietnam yemen zambia zimbabwe england scotland wales northern ireland puerto rico hong kong macau greenland deutschland españa brasil méxico italia nippon"
  .split(" ");
// Multi-word countries are matched as phrases; the list above is split on spaces, so phrases are listed again here.
export const PHRASES = ["burkina faso", "costa rica", "czech republic", "dominican republic", "el salvador", "new zealand", "north korea", "north macedonia",
  "papua new guinea", "san marino", "saudi arabia", "sierra leone", "south africa", "south korea", "south sudan", "sri lanka", "trinidad and tobago",
  "united arab emirates", "united kingdom", "united states", "northern ireland", "puerto rico", "hong kong",
  "new york", "los angeles", "san francisco", "san diego", "san jose", "san antonio", "las vegas", "new orleans", "salt lake city", "kansas city",
  "st louis", "st. louis", "oklahoma city", "fort worth", "el paso", "long beach", "virginia beach", "colorado springs", "santa monica", "palo alto",
  "mexico city", "rio de janeiro", "sao paulo", "são paulo", "buenos aires", "belo horizonte", "porto alegre", "santo domingo", "panama city",
  "kuala lumpur", "ho chi minh city", "hong kong", "tel aviv", "abu dhabi", "cape town", "port elizabeth", "addis ababa", "dar es salaam",
  "new delhi", "navi mumbai", "the hague", "frankfurt am main", "saint petersburg", "st petersburg", "las palmas", "palma de mallorca",
  "new jersey", "new mexico", "new hampshire", "north carolina", "south carolina", "north dakota", "south dakota", "west virginia", "rhode island",
  "british columbia", "new south wales", "western australia", "south australia", "northern territory", "tamil nadu", "uttar pradesh",
  "madhya pradesh", "andhra pradesh", "west bengal", "nova scotia", "new brunswick"];
export const REGIONS = "alabama alaska arizona arkansas california colorado connecticut delaware florida georgia hawaii idaho illinois indiana iowa kansas kentucky louisiana maine maryland massachusetts michigan minnesota mississippi missouri montana nebraska nevada ohio oklahoma oregon pennsylvania tennessee texas utah vermont virginia washington wisconsin wyoming ontario quebec alberta manitoba saskatchewan queensland victoria tasmania bavaria bayern catalonia andalusia lombardy tuscany sicily brittany normandy provence maharashtra karnataka kerala gujarat rajasthan punjab telangana bihar odisha assam haryana goa delhi"
  .split(" ");
export const CITIES = ("tokyo yokohama osaka nagoya sapporo kobe kyoto fukuoka kawasaki hiroshima sendai seoul busan incheon daegu beijing shanghai guangzhou shenzhen " +
  "chengdu chongqing tianjin wuhan hangzhou nanjing xian suzhou taipei kaohsiung manila quezon cebu davao jakarta surabaya bandung medan bangkok " +
  "hanoi saigon singapore yangon dhaka chittagong karachi lahore islamabad faisalabad rawalpindi kabul tehran mashhad isfahan baghdad riyadh jeddah " +
  "mecca medina dubai sharjah doha manama muscat kuwait amman beirut damascus jerusalem haifa istanbul ankara izmir antalya cairo alexandria giza " +
  "casablanca rabat marrakesh tunis algiers tripoli lagos abuja ibadan kano accra kumasi dakar abidjan nairobi mombasa kampala kigali kinshasa " +
  "luanda harare lusaka johannesburg pretoria durban soweto maputo antananarivo khartoum mumbai bombay delhi bangalore bengaluru hyderabad chennai " +
  "madras kolkata calcutta pune ahmedabad surat jaipur lucknow kanpur nagpur indore bhopal patna vadodara ludhiana agra nashik thane kochi " +
  "coimbatore mysore mysuru chandigarh guwahati noida gurgaon gurugram visakhapatnam indiranagar koramangala colombo kathmandu thimphu " +
  "moscow petersburg novosibirsk yekaterinburg kazan kyiv kiev kharkiv odesa lviv minsk warsaw krakow wroclaw gdansk poznan lodz prague brno " +
  "bratislava vienna graz salzburg budapest bucharest cluj sofia belgrade zagreb ljubljana sarajevo skopje tirana athens thessaloniki " +
  "berlin hamburg munich münchen cologne köln frankfurt stuttgart düsseldorf dusseldorf dortmund essen leipzig bremen dresden hanover hannover " +
  "nuremberg nürnberg bonn mannheim zurich zürich geneva basel bern lausanne paris marseille lyon toulouse nice nantes strasbourg montpellier " +
  "bordeaux lille rennes reims brussels antwerp ghent bruges liege amsterdam rotterdam utrecht eindhoven groningen luxembourg london birmingham " +
  "manchester liverpool leeds sheffield bristol glasgow edinburgh cardiff belfast newcastle nottingham leicester coventry bradford southampton " +
  "brighton oxford cambridge york aberdeen dundee swansea dublin cork galway limerick madrid barcelona valencia seville sevilla zaragoza malaga " +
  "málaga bilbao murcia palma alicante granada lisbon lisboa porto braga coimbra rome roma milan milano naples napoli turin torino palermo genoa " +
  "genova bologna florence firenze venice venezia verona bari catania stockholm gothenburg malmo malmö uppsala oslo bergen trondheim copenhagen " +
  "aarhus odense helsinki espoo tampere turku reykjavik tallinn riga vilnius kaunas " +
  "toronto montreal vancouver calgary edmonton ottawa winnipeg hamilton halifax victoria quebec " +
  "chicago houston phoenix philadelphia dallas austin jacksonville columbus charlotte indianapolis seattle denver boston detroit nashville memphis " +
  "portland baltimore milwaukee albuquerque tucson fresno sacramento atlanta miami oakland minneapolis tulsa cleveland wichita arlington tampa " +
  "orlando pittsburgh cincinnati raleigh omaha honolulu anchorage newark buffalo madison reno boise spokane richmond louisville birmingham " +
  "brooklyn manhattan queens bronx hoboken berkeley pasadena irvine anaheim scottsdale tacoma " +
  "sydney melbourne brisbane perth adelaide canberra hobart darwin gold coast newcastle wollongong geelong auckland wellington christchurch " +
  "bogota bogotá medellin medellín cali barranquilla lima arequipa quito guayaquil caracas maracaibo santiago valparaiso montevideo asuncion " +
  "asunción la paz cordoba córdoba rosario mendoza recife salvador fortaleza brasilia brasília curitiba manaus belem campinas guadalajara " +
  "monterrey puebla tijuana leon león juarez cancun cancún merida mérida havana kingston").split(" ");
