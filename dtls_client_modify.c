#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <unistd.h> // open,read,write,sleep 함수를 위해 필요
#include <termios.h> // 시리얼 포트 설정을 위해 필요
#include <fcntl.h>  // 파일 제어 옵션을 위해 필요(open 옵션용 O_RDWR 등)

// ptrhead 헤더 (thread용)
#include <pthread.h>

// Mbed TLS 헤더
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/error.h>
#include <mbedtls/base64.h> // Base64 함수를 위해 헤더 추가
#include <mbedtls/debug.h> // 해당 라인 추가하지 않을 시 디버그 함수 사용 불가 및 컴파일 에러 발생

// --- 사용자 설정 ---
#define SERVER_ADDR "whatthebus.duckdns.org" // 실제 DTLS 서버 IP 주소
#define SERVER_PORT "5684"      // 실제 DTLS 서버 포트

// PSK 정보 (파이썬 코드의 PSK_IDENTITY, PSK_KEY와 동일)
const unsigned char PSK_IDENTITY[] = "SHUTTLE_01";

// 타이머 콜백을 위한 컨텍스트 구조체
struct timing_delay_context {
    uint32_t start_time;
    uint32_t int_ms;
    uint32_t fin_ms;
};

// thread 공유 데이터용 struct
struct nmea_set {
    char gpgga[256];        //gpgga 데이터 모음
    int gpgga_ready;
};

static struct nmea_set latest_set;      // thread용 공유 메모리
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;    // mutex lock을 위한 코드
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;      // GPGGA 데이터가 오면 main thread를 깨울 코드(no polling, busy wait 방지)

// Mbed TLS 오류 출력 헬퍼 함수
void print_mbedtls_error(int ret, const char* func_name) {
    if (ret != 0) {
        char error_buf[100];
        mbedtls_strerror(ret, error_buf, 100);
        fprintf(stderr, "ERROR: %s failed with %d: %s\n", func_name, ret, error_buf);
    }
}


void my_debug(void *ctx, int level, const char *file, int line, const char *str) {
    printf("%s:%04d: %s", file, line, str);
}


// 타이머를 설정하는 콜백 함수 (Mbed TLS가 호출)
void my_set_timer(void *ctx, uint32_t int_ms, uint32_t fin_ms) {
    struct timing_delay_context *timer = (struct timing_delay_context *)ctx;
    timer->int_ms = int_ms;
    timer->fin_ms = fin_ms;
    if (fin_ms != 0) {
        timer->start_time = (uint32_t)time(NULL);
    }
}


// 타이머 상태를 반환하는 콜백 함수 (Mbed TLS가 호출)
int my_get_timer(void *ctx) {
    struct timing_delay_context *timer = (struct timing_delay_context *)ctx;

    if (timer->fin_ms == 0) {
        return -1; // 타이머 비활성화 상태
    }

    uint32_t elapsed_ms = ((uint32_t)time(NULL) - timer->start_time) * 1000;

    if (elapsed_ms >= timer->fin_ms) {
        return 2; // 최종 시간 만료
    }
    if (elapsed_ms >= timer->int_ms) {
        return 1; // 중간 시간 만료
    }
    return 0; // 아직 시간 남음
}

// nmea law데이터를 37.~ 즉 decimal로 변환하는 작업입니다.
double nmea_to_decimal(double raw) {
    int degrees = (int)(raw / 100);
    double minutes = raw - (degrees * 100);
    return degrees + minutes / 60.0;
}

// open 이후 지속적으로 neo-6m으로부터 데이터를 읽는 워커 쓰레드입니다.
void* read_from_neo6m(void *args) {

    // NEO-6M 초기화 코드 (시리얼 포트 설정 등)

    //O_RDWR : 읽기/쓰기 모드, O_NOCTTY : 이 장치를 제어 터미널로 사용하지 않음, O_NDELAY : 논블로킹 모드
    int neo6m_fd = open("/dev/ttyACM0", O_RDWR | O_NOCTTY | O_NDELAY);

    if (neo6m_fd == -1) {
        perror("Unable to open /dev/ttyACM0");
        return NULL;
    }

    // 시리얼 포트 옵션 설정
    struct termios options;

    tcgetattr(neo6m_fd, &options);      //현재 설정 읽기

    cfsetispeed(&options, B9600); // 입력 속도 설정(GPS 모듈 기본 속도)
    cfsetospeed(&options, B9600); // 출력 속도 설정

    options.c_cflag |= (CLOCAL | CREAD); // 로컬 연결, 수신 가능
    options.c_cflag &= ~PARENB; // 패리티 비트 없음(특정 비트 끄기?)
    options.c_cflag &= ~CSTOPB; // 1 스톱 비트(특정 비트 끄기?)
    options.c_cflag &= ~CSIZE; // 데이터 비트 마스크(특정 비트 끄기?)
    options.c_cflag |= CS8; // 8 데이터 비트(특정 비트 셋팅)

    tcsetattr(neo6m_fd, TCSANOW, &options); // 즉시 설정 적용
    // NEO-6M 초기화 코드 끝

    char buf[256];     //읽을 버퍼
    char linebuf[256];
    int pos = 0;
    int n;


    while (1) {
        int n = read(neo6m_fd, buf, sizeof(buf));

        // 아무것도 읽지 않은 경우는 continue
        if (n <= 0) continue;

        // 읽은 글자 갯수 반복문을 돌림
        for (int i = 0; i < n; i++) {
            linebuf[pos++] = buf[i];

            if (buf[i] == '\n') {
                linebuf[pos] = '\0';
                
                // GPGGA 라인을 발견할 경우
                if (strncmp(linebuf, "$GPGGA", 6) == 0) {

                    // race condition 방지를 위한 critical section 진입
                    // mutex lock을 해서 임계영역 설정
                    pthread_mutex_lock(&lock);
                    
                    // 파싱된 라인을 공유 구조체 변수에 저장
                    strncpy(latest_set.gpgga, linebuf, sizeof(latest_set.gpgga));
                    latest_set.gpgga_ready = 1;

                    // main_thread 깨우기
                    pthread_cond_signal(&cond);
                    
                    // 임계영역 해제
                    pthread_mutex_unlock(&lock);
                }

                // 라인을 다시 0으로 초기화
                pos = 0;
            }
        }
    }
}

// 메인 쓰레드
int main() {
    int ret;

    time_t send = 0;

    // thread id 설정
    pthread_t thread_id;

    // 1. Mbed TLS 컨텍스트 구조체 초기화
        mbedtls_net_context server_fd;
        mbedtls_ssl_context ssl;
        mbedtls_ssl_config conf;
        mbedtls_entropy_context entropy;
        mbedtls_ctr_drbg_context ctr_drbg;
        const char *pers = "dtls_client_example";

        // 리더 쓰레드를 실행합니다. 
        // 인자로선 핸들링할 id, null, 실행할 함수, 함수 인잣값입니다.
        pthread_create(&thread_id, NULL, read_from_neo6m, NULL);

        mbedtls_net_init(&server_fd);
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&ctr_drbg);

        // 위도, 경도 변수 초기화
        double latitude = 0.0;
        double longitude = 0.0;

        // 2. 난수 생성기(RNG) 초기화
        ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                    (const unsigned char *)pers, strlen(pers));
        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_ctr_drbg_seed");
            return 1;
        }

        // 2. 디코딩된 바이트를 저장할 버퍼. Base64 문자열 길이보다 작거나 같으므로 충분한 크기로 선언
        unsigned char psk_key_bytes[128];
        size_t key_len; // 디코딩 후 실제 키의 길이를 저장할 변수

        const char *psk_key_base64;

        // 3. mbedtls_base64_decode() 함수 호출
        ret = mbedtls_base64_decode(psk_key_bytes, sizeof(psk_key_bytes), &key_len,
                                    (const unsigned char *)psk_key_base64, strlen(psk_key_base64));

        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_base64_decode");
            fprintf(stderr, "ERROR: Failed to decode Base64 PSK key. Check if the key is valid.\n");
            return 1;
        }
        printf("Base64 key decoded successfully. Key length: %zu bytes\n", key_len);

        // --- Base64 키 디코딩 부분 끝 ---

        // 3. UDP 소켓 연결
        printf("Connecting to udp/%s/%s...\n", SERVER_ADDR, SERVER_PORT);
        ret = mbedtls_net_connect(&server_fd, SERVER_ADDR, SERVER_PORT, MBEDTLS_NET_PROTO_UDP);
        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_net_connect");
            return 1;
        }

        // 4. DTLS 설정
        ret = mbedtls_ssl_config_defaults(&conf,
                                        MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_ssl_config_defaults");
            return 1;
        }

        // 5. PSK 및 암호 그룹(Ciphersuite) 설정 (가장 중요)
        // PSK 키와 ID를 설정합니다.
        ret = mbedtls_ssl_conf_psk(&conf,
                                psk_key_bytes, key_len,
                                PSK_IDENTITY, sizeof(PSK_IDENTITY) - 1);

        // 디버그 메시지 활성화
        mbedtls_ssl_conf_dbg(&conf, my_debug, stdout);
        mbedtls_debug_set_threshold(4); // 0(No output) ~ 4(Verbose)
        
        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_ssl_conf_psk");
            return 1;
        }
        // 이 PSK를 어떤 암호화 방식과 함께 쓸지 명시적으로 지정해야 합니다.
        const int psk_ciphersuites[] = {
            MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
            MBEDTLS_TLS_PSK_WITH_AES_128_CCM_8,

        // 기존에 추가했던 다른 옵션들도 만약을 위해 남겨둘 수 있습니다.
        MBEDTLS_TLS_PSK_WITH_AES_256_GCM_SHA384,
        MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256, 
            0 // 배열의 끝은 0으로 표시
        };
        mbedtls_ssl_conf_ciphersuites(&conf, psk_ciphersuites);


        // 6. RNG 함수를 SSL 설정에 등록
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);

        // 7. SSL 컨텍스트에 설정 적용
        ret = mbedtls_ssl_setup(&ssl, &conf);
        if (ret != 0) {
            print_mbedtls_error(ret, "mbedtls_ssl_setup");
            return 1;
        }

        struct timing_delay_context timer_ctx;

        // 2. DTLS를 위한 타이머 콜백 등록 (필수!)
        mbedtls_ssl_set_timer_cb(&ssl, &timer_ctx, my_set_timer, my_get_timer);

        // 8. SSL 컨텍스트와 네트워크 소켓 연결
        mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

        // 9. DTLS 핸드셰이크 수행
        printf("Performing DTLS handshake...\n");
        while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                print_mbedtls_error(ret, "mbedtls_ssl_handshake");
                return 1;
            }
        }
        printf("DTLS handshake successful!\n\n");

        // 난수 생성을 위한 시드 설정
        srand(time(NULL));

        // 10. 주기적으로 JSON 데이터 전송 
        while (1) {

            //  공유 struct로 부터 읽어와서 데이터를 파싱
            char *token;        //token을 위한 포인터
            int idx = 0;
            char line[256];     //GPGGA가 담긴 라인 512바이트

            // 읽기를 위한 뮤택스 임계영역 설정
            pthread_mutex_lock(&lock);

            // 새로운 데이터가 올 때까지 block한다
            while (!latest_set.gpgga_ready) {
                // 해당 함수는 mutex 해제
                // cond 신호가 올 때까지 sleep
                // 깨워지면 mutex 다시 lock
                // 이후 코드를 실행한다.  
                pthread_cond_wait(&cond, &lock);
            }

            strncpy(line, latest_set.gpgga, sizeof(line));
            
            // 다시 gpgga_ready 플래그를 0으로 설정
            latest_set.gpgga_ready = 0;

            // 임계영역 해제
            pthread_mutex_unlock(&lock);

            //latitude, longitude 변수 초기화
            int field_index = 0;    //필드 인덱스 초기화
            latitude = 0.0;  //위도 필드 
            longitude = 0.0; //경도 필드
            char lat_hemi;   // 위도 방향 토큰
            char lon_hemi;   // 경도 방향 토큰

            //파싱한 라인에서 토큰화 시작
            token = strtok(line, ",");

            //토큰화 진행
            while(token != NULL) {

                //토큰의 인덱스를 증가
                field_index++;

                if (field_index == 3) { // 위도 필드(3번째 필드)
                    latitude = nmea_to_decimal(atof(token));
                } else if (field_index == 4) {     // N / S
                    lat_hemi = token[0];         // 'N' or 'S'
                }else if (field_index == 5) { // 경도 필드(5번째 필드)
                    longitude = nmea_to_decimal(atof(token));
                } else if (field_index == 6) {     // E / W
                   lon_hemi = token[0];         // 'E' or 'W'
                }

                if (lat_hemi == 'S') latitude = -latitude;
                if (lon_hemi == 'W') longitude = -longitude;

                //다음 토큰으로 포인터 이동
                token = strtok(NULL, ",");
            }
            

            char message[256];
            long timestamp = (long)(time(NULL) * 1000);
            time_t now = time(NULL);

            // JSON 문자열 생성 (snprintf 사용)
            snprintf(message, sizeof(message),
                    "{\"shuttleId\":\"SHUTTLE_01\",\"latitude\":%.6f,\"longitude\":%.6f,\"timestamp\":%ld}",
                    latitude, longitude, timestamp);

            // 시간 체크로 5초 주기 전송
            if (now - send >= 5) {
            // 암호화된 데이터 전송
            ret = mbedtls_ssl_write(&ssl, (const unsigned char *)message, strlen(message));
            if (ret < 0) {
                print_mbedtls_error(ret, "mbedtls_ssl_write");
                break; // 쓰기 실패 시 루프 종료
            }
            
            printf("Sent (%d bytes): %s\n", ret, message);
            send = now;     // 시간 업데이트        
        }

    }

        // 11. 리소스 정리
        printf("\nClosing connection...\n");
        mbedtls_ssl_close_notify(&ssl);
        mbedtls_net_free(&server_fd);
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        mbedtls_ctr_drbg_free(&ctr_drbg);
        mbedtls_entropy_free(&entropy);

        return 0;
    } 