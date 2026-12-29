#!/bin/sh
# Waits for Kibana and registers the data views used to explore Sentinel logs.
KIBANA=http://kibana:5601

until curl -fs "$KIBANA/api/status" >/dev/null; do
  echo "Kibana bekleniyor..."
  sleep 5
done

create_view() {
  curl -s -o /dev/null -w "%{http_code} $1\n" -X POST "$KIBANA/api/data_views/data_view" \
    -H "kbn-xsrf: true" -H "Content-Type: application/json" \
    -d "{\"data_view\":{\"id\":\"$1\",\"title\":\"$2\",\"name\":\"$3\",\"timeFieldName\":\"@timestamp\"},\"override\":true}"
}

create_view sentinel-events "sentinel-events-*" "Sentinel Olay Kayitlari"
create_view sentinel-metrics "sentinel-metrics-*" "Sentinel Olcumleri"
