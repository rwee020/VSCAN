import os
import psycopg

from dotenv import load_dotenv

load_dotenv()

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC


BASE_URL = "https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/Vulnerability_Alerts/"


# ==========================
# 連接 PostgreSQL
# ==========================

def connect_db():
    return psycopg.connect(
            dbname=os.getenv("DB_NAME"),
            user=os.getenv("DB_USER"),
            password=os.getenv("DB_PASSWORD"),
            host=os.getenv("DB_HOST"),
            port=os.getenv("DB_PORT")
        )


# ==========================
# 抓目前頁面的文章資料
# ==========================

def get_data(driver):

    WebDriverWait(driver, 15).until(
        EC.presence_of_all_elements_located(
            (
                By.CSS_SELECTOR,
                "a.link_style.flex-space-between"
            )
        )
    )

    links = driver.find_elements(
        By.CSS_SELECTOR,
        "a.link_style.flex-space-between"
    )

    articles = []

    for link in links:

        href = link.get_attribute(
            "href"
        )

        spans = link.find_elements(
            By.TAG_NAME,
            "span"
        )

        if len(spans) >= 2:

            title = spans[0].text.strip()
            date = spans[1].text.strip()

        else:

            title = link.text.strip()
            date = ""

        articles.append(
            {
                "title": title,
                "date": date,
                "url": href
            }
        )

    return articles


# ==========================
# 抓文章內頁的影響平台
# ==========================

def get_platforms(driver, url):

    try:

        driver.get(url)

        WebDriverWait(driver, 15).until(
            EC.presence_of_element_located(
                (
                    By.CLASS_NAME,
                    "html_container"
                )
            )
        )


        # ==========================
        # 新版文章
        # ==========================

        titles = driver.find_elements(
            By.CSS_SELECTOR,
            "p.title-decoration"
        )

        for title in titles:

            title_text = title.text.strip()
            title_text = title_text.rstrip("：:")

            if title_text == "影響平台":

                content = title.find_element(
                    By.XPATH,
                    "following-sibling::p[contains(@class, 'title-decoration-content')][1]"
                )

                text = content.text.strip()

                platforms = [
                    line.strip()
                    for line in text.split("\n")
                    if line.strip()
                ]

                return platforms


        # ==========================
        # 舊版文章
        # ==========================

        paragraphs = driver.find_elements(
            By.CSS_SELECTOR,
            "div.html_container p"
        )

        for index, paragraph in enumerate(paragraphs):

            title_text = paragraph.text.strip()
            title_text = title_text.rstrip("：:")

            if title_text == "影響平台":

                platforms = []

                for next_paragraph in paragraphs[index + 1:]:

                    text = next_paragraph.text.strip()

                    if not text:
                        continue

                    end_text = text.rstrip("：:")

                    if end_text in [
                        "處置建議",
                        "建議措施",
                        "CVE編號",
                        "參考資料"
                    ]:
                        break

                    lines = [
                        line.strip()
                        for line in text.split("\n")
                        if line.strip()
                    ]

                    platforms.extend(lines)

                return platforms


        return []


    except Exception as e:

        print(
            f"[錯誤] 文章讀取失敗：{url}"
        )

        print(e)

        return None


# ==========================
# 存入 PostgreSQL
# ==========================

def save_to_db(
    conn,
    title,
    date,
    url,
    platforms
):

    # content 存原始影響平台文字
    content = "\n".join(
        platforms
    )

    with conn.cursor() as cur:

        # ==========================
        # vulnerability_articles
        # ==========================

        cur.execute(
            """
            INSERT INTO vulnerability_articles (
                title,
                publish_date,
                url,
                content
            )
            VALUES (
                %s,
                %s,
                %s,
                %s
            )

            ON CONFLICT (url)
            DO UPDATE SET
                title = EXCLUDED.title,
                publish_date = EXCLUDED.publish_date,
                content = EXCLUDED.content

            RETURNING id
            """,
            (
                title,
                date,
                url,
                content
            )
        )

        article_id = cur.fetchone()[0]


        # ==========================
        # affected_platforms
        #
        # 先只存原始 platform
        # vendor / product 先不拆
        # ==========================

        for platform in platforms:
            print("長度：", len(platform), "|", platform[:100])
            cur.execute(
                """
                INSERT INTO affected_platforms (
                    article_id,
                    platform
                )
                VALUES (
                    %s,
                    %s
                )

                ON CONFLICT (
                    article_id,
                    platform
                )
                DO NOTHING
                """,
                (
                    article_id,
                    platform
                )
            )

    conn.commit()


# ==========================
# 換頁
# ==========================

def next_page(driver):

    next_button = driver.find_element(
        By.CSS_SELECTOR,
        "button.next"
    )


    # ==========================
    # 已經最後一頁
    # ==========================

    if next_button.get_attribute(
        "disabled"
    ) is not None:

        return False


    # ==========================
    # 記錄目前第一篇網址
    # ==========================

    articles = get_data(
        driver
    )

    old_first_url = articles[0][
        "url"
    ]


    # ==========================
    # 點下一頁
    # ==========================

    driver.execute_script(
        "arguments[0].click();",
        next_button
    )


    # ==========================
    # 等待換頁成功
    # ==========================

    WebDriverWait(driver, 15).until(

        lambda d:

        d.find_elements(
            By.CSS_SELECTOR,
            "a.link_style.flex-space-between"
        )[0].get_attribute(
            "href"
        )

        != old_first_url

    )


    return True


# ==========================
# 主程式
# ==========================

def main():

    # ==========================
    # 檢查 DB_PASSWORD
    # ==========================

    if not os.getenv("DB_PASSWORD"):

        print(
            "找不到 DB_PASSWORD 環境變數"
        )

        return


    # ==========================
    # PostgreSQL
    # ==========================

    conn = connect_db()


    # ==========================
    # Selenium
    # ==========================

    options = Options()

    options.add_argument(
        "--headless"
    )


    # 列表頁
    list_driver = webdriver.Chrome(
        options=options
    )


    # 文章頁
    article_driver = webdriver.Chrome(
        options=options
    )


    try:

        list_driver.get(
            BASE_URL
        )

        page_num = 1


        # ==========================
        # 一頁一頁處理
        # ==========================

        while True:

            print()

            print(
                f"--- 正在處理第 {page_num} 頁 ---"
            )


            # ==========================
            # 抓目前頁面資料
            # ==========================

            articles = get_data(
                list_driver
            )


            print(
                "本頁找到",
                len(articles),
                "筆"
            )


            # ==========================
            # 逐篇抓影響平台
            # ==========================

            for article in articles:

                platforms = get_platforms(
                    article_driver,
                    article["url"]
                )


                # --------------------------
                # 抓取失敗
                # --------------------------

                if platforms is None:

                    print(
                        "[抓取失敗]",
                        article["title"]
                    )

                    continue


                # --------------------------
                # 存進資料庫
                # --------------------------

                save_to_db(
                    conn,
                    article["title"],
                    article["date"],
                    article["url"],
                    platforms
                )


                # --------------------------
                # 顯示結果
                # --------------------------

                if len(platforms) == 0:

                    platforms_str = (
                        "無影響平台"
                    )

                else:

                    platforms_str = ", ".join(
                        platforms
                    )


                print(
                    f"[{article['date']}] "
                    f"{article['title']} "
                    f"| 平台: {platforms_str}"
                )


            # ==========================
            # 下一頁
            # ==========================

            has_next_page = next_page(
                list_driver
            )


            if not has_next_page:

                print()

                print(
                    "已達最後一頁，結束抓取。"
                )

                break


            page_num += 1


    finally:

        list_driver.quit()
        article_driver.quit()
        conn.close()


# ==========================
# 執行
# ==========================

if __name__ == "__main__":

    main()