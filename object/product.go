// Copyright 2022 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"fmt"

	"github.com/kumi-blocks/kagi/util"
	"github.com/xorm-io/core"
)

type Product struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100)" json:"createdTime"`
	DisplayName string `xorm:"varchar(100)" json:"displayName"`

	Image                 string    `xorm:"varchar(100)" json:"image"`
	Detail                string    `xorm:"varchar(1000)" json:"detail"`
	Description           string    `xorm:"mediumtext" json:"description"`
	Tag                   string    `xorm:"varchar(100)" json:"tag"`
	Currency              string    `xorm:"varchar(100)" json:"currency"`
	Price                 float64   `json:"price"`
	Quantity              int       `json:"quantity"`
	Sold                  int       `json:"sold"`
	IsRecharge            bool      `json:"isRecharge"`
	RechargeOptions       []float64 `xorm:"varchar(500)" json:"rechargeOptions"`
	DisableCustomRecharge bool      `json:"disableCustomRecharge"`
	Providers             []string  `xorm:"varchar(255)" json:"providers"`
	SuccessUrl            string    `xorm:"varchar(1000)" json:"successUrl"`

	State string `xorm:"varchar(100)" json:"state"`

	Properties map[string]string `xorm:"mediumtext" json:"properties"`

	ProviderObjs []*Provider `xorm:"-" json:"providerObjs"`
}

func GetProducts(owner string) ([]*Product, error) {
	products := []*Product{}
	err := ormer.Engine.Desc("created_time").Find(&products, &Product{Owner: owner})
	if err != nil {
		return products, err
	}

	return products, nil
}

func getProduct(owner string, name string) (*Product, error) {
	if owner == "" || name == "" {
		return nil, nil
	}

	product := Product{Owner: owner, Name: name}
	existed, err := ormer.Engine.Get(&product)
	if err != nil {
		return nil, err
	}

	if existed {
		return &product, nil
	} else {
		return nil, nil
	}
}

func GetProduct(id string) (*Product, error) {
	owner, name, err := util.GetOwnerAndNameFromIdWithError(id)
	if err != nil {
		return nil, err
	}
	return getProduct(owner, name)
}

func UpdateProductStock(productInfos []ProductInfo) error {
	var (
		affected int64
		err      error
	)
	for _, product := range productInfos {
		if product.IsRecharge {
			affected, err = ormer.Engine.ID(core.PK{product.Owner, product.Name}).
				Incr("sold", product.Quantity).
				Update(&Product{})
		} else {
			affected, err = ormer.Engine.ID(core.PK{product.Owner, product.Name}).
				Where("quantity >= ?", product.Quantity).
				Decr("quantity", product.Quantity).
				Incr("sold", product.Quantity).
				Update(&Product{})
		}

		if err != nil {
			return err
		}
		if affected == 0 {
			if product.IsRecharge {
				return fmt.Errorf("failed to update stock for product: %s", product.Name)
			}
			return fmt.Errorf("insufficient stock for product: %s", product.Name)
		}
	}
	return nil
}

func UpdateProduct(id string, product *Product) (bool, error) {
	owner, name, err := util.GetOwnerAndNameFromIdWithError(id)
	if err != nil {
		return false, err
	}
	if p, err := getProduct(owner, name); err != nil {
		return false, err
	} else if p == nil {
		return false, nil
	}

	err = checkProduct(product)
	if err != nil {
		return false, err
	}

	affected, err := ormer.Engine.ID(core.PK{owner, name}).AllCols().Update(product)
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

func AddProduct(product *Product) (bool, error) {
	err := checkProduct(product)
	if err != nil {
		return false, err
	}

	affected, err := ormer.Engine.Insert(product)
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

func checkProduct(product *Product) error {
	if product == nil {
		return fmt.Errorf("the product not exist")
	}

	if product.Currency == "" {
		return fmt.Errorf("currency cannot be empty")
	}

	if len(product.Providers) == 0 {
		providers, err := GetProvidersByCategory(product.Owner, "Payment")
		if err != nil {
			return err
		}
		if len(providers) == 0 {
			return fmt.Errorf("no payment provider available")
		}

		for _, provider := range providers {
			if provider.Type != "Alipay" || product.Currency == "CNY" {
				product.Providers = append(product.Providers, provider.Name)
			}
		}

		if len(product.Providers) == 0 {
			return fmt.Errorf("no compatible payment provider available for currency: %s", product.Currency)
		}
	} else {
		for _, providerName := range product.Providers {
			provider, err := getProvider(product.Owner, providerName)
			if err != nil {
				return err
			}
			if provider != nil && provider.Type == "Alipay" && product.Currency != "CNY" {
				return fmt.Errorf("alipay provider only supports CNY, got: %s", product.Currency)
			}
		}
	}
	return nil
}

func DeleteProduct(product *Product) (bool, error) {
	affected, err := ormer.Engine.ID(core.PK{product.Owner, product.Name}).Delete(&Product{})
	if err != nil {
		return false, err
	}

	return affected != 0, nil
}

func (product *Product) GetId() string {
	return fmt.Sprintf("%s/%s", product.Owner, product.Name)
}

func getOrderProducts(owner string, productNames []string) ([]Product, error) {
	if len(productNames) == 0 {
		return []Product{}, nil
	}

	var products []Product
	err := ormer.Engine.
		Where("owner = ?", owner).
		In("name", productNames).
		Find(&products)
	if err != nil {
		return nil, err
	}

	productMap := make(map[string]Product, len(products))
	for _, product := range products {
		productMap[product.Name] = product
	}

	orderedProducts := make([]Product, 0, len(productNames))
	for _, productName := range productNames {
		product, ok := productMap[productName]
		if !ok {
			return nil, fmt.Errorf("the product: %s does not exist", productName)
		}
		orderedProducts = append(orderedProducts, product)
	}
	return orderedProducts, nil
}
